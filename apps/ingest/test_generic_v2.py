"""Single-message generic v2 preparation, without HTTP or persistence."""
from contextlib import ExitStack
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
import json
import sys
from time import perf_counter
from unittest.mock import patch
from uuid import UUID

from django.test import SimpleTestCase, override_settings

from apps.ingest.generic_v2 import prepare_generic_log_v2
from apps.ingest.logs_v2 import LogValidationError
from apps.ingest.receipt_service import PreparedDelivery, _validate_plan
from apps.ingest.test_logs_v2 import haproxy, nginx
from apps.ingest.test_security_logs_v2 import decision, fail2ban
from apps.logs.models import SecurityLog


@override_settings(TIME_ZONE="UTC", ENABLE_GEO_LOOKUP=True)
class GenericLogV2PreparationTests(SimpleTestCase):
    organization_uuid = UUID("b4593898-f1ac-4b02-b290-5a17fc44aa0d")
    delivery_uuid = UUID("123e4567-e89b-42d3-a456-426614174000")
    trusted_time = datetime(2026, 10, 18, 13, 0, 0, 123456, tzinfo=timezone.utc)
    sources = (("nginx", nginx), ("haproxy", haproxy),
               ("crowdsec", decision), ("fail2ban", fail2ban))

    def prepare(self, source="nginx", message=None, *, data=None, raw_body=None, **changes):
        if raw_body is None:
            if data is None:
                message = dict(self.sources)[source]() if message is None else message
                data = {"source_type": source, "message": message}
            raw_body = json.dumps(data).encode()
        return prepare_generic_log_v2(**{
            "raw_body": raw_body, "organization_uuid": self.organization_uuid,
            "delivery_uuid": self.delivery_uuid, "trusted_time": self.trusted_time, **changes,
        })

    def assert_invalid(self, *, status=400, code="invalid_payload", **kwargs):
        with self.assertRaises(LogValidationError) as raised:
            self.prepare(**kwargs)
        self.assertEqual((raised.exception.http_status, raised.exception.code), (status, code))
        self.assertEqual(str(raised.exception), code)
        self.assertFalse(hasattr(raised.exception, "response_body"))
        self.assertFalse(hasattr(raised.exception, "persist"))

    def assert_receipt(self, plan):
        receipt = PreparedDelivery(plan.http_status, plan.response_body, lambda **kwargs: 1)
        self.assertEqual(_validate_plan(receipt, self.delivery_uuid, "/api/v1/ingest/log/"), 1)

    def test_all_sources_return_exact_201_acknowledgment_with_finalized_log_id(self):
        for source, message in self.sources:
            with self.subTest(source=source):
                plan = self.prepare(source, message())
                self.assertEqual(plan.http_status, 201)
                self.assertEqual(plan.log.source_type, source)
                self.assertEqual(plan.response_body,
                                 b'{"delivery_id":"123e4567-e89b-42d3-a456-426614174000",'
                                 b'"result":"accepted","accepted_count":1,"rejected":[],"log_id":"'
                                 + str(plan.log.id).encode() + b'"}')
                self.assertLessEqual(len(plan.response_body), 65536)
                self.assert_receipt(plan)

    def test_nginx_combined_common_and_whitespace_mappings(self):
        for agent in ("curl/8.0", "-", None):
            raw = "  " + nginx(agent=agent) + "\n"
            log = self.prepare(message=raw).log
            self.assertEqual((log.src_ip, log.method, log.path, log.status_code, log.bytes_sent),
                             ("192.0.2.10", "GET", "/api/test", 200, 1234))
            self.assertEqual(log.user_agent, "curl/8.0" if agent == "curl/8.0" else "")
            self.assertEqual(log.raw_log, raw.strip())
            self.assertEqual(log.metadata, {"remote_user": "admin", "request_full": "GET /api/test HTTP/1.1"})
        log = self.prepare(message=nginx().replace("- admin", "- -")).log
        self.assertEqual(log.metadata["remote_user"], "")

    def test_haproxy_port_backend_timings_and_raw_whitespace_mappings(self):
        raw = "  " + haproxy().replace("app/server1", "app/cluster/server1") + "\n"
        log = self.prepare("haproxy", raw).log
        self.assertEqual((log.src_ip, log.src_port, log.method, log.path, log.status_code, log.bytes_sent),
                         ("192.0.2.11", 54321, "POST", "/login", 403, 567))
        self.assertEqual(log.raw_log, raw)
        self.assertEqual(log.metadata, {"frontend": "https-in", "backend": "app/cluster",
                                       "timings": {"tq": -1, "tw": 0, "tc": 1, "tr": 12, "tt": 13}})

    def test_http_action_and_severity_rules(self):
        for source, line in self.sources[:2]:
            for status, expected in ((0, ("allow", "low")), (200, ("allow", "low")),
                                     (404, ("deny", "low")), (403, ("deny", "medium")),
                                     (429, ("rate_limit", "medium")), (500, ("deny", "high"))):
                log = self.prepare(source, line(status=str(status))).log
                self.assertEqual((log.action, log.severity), expected)

    def test_crowdsec_metadata_and_action_severity_rules(self):
        member = decision()
        log = self.prepare("crowdsec", member).log
        self.assertEqual(log.raw_log, json.dumps(member))
        self.assertEqual((log.src_ip, log.reason), ("192.0.2.10", "crowdsecurity/http-bad-user-agent"))
        self.assertEqual(log.metadata, {"decision_id": 1234, "duration": "4h", "scope": "Ip",
                                       "scenario": "crowdsecurity/http-bad-user-agent", "origin": "cscli"})
        for kind, action in (("BAN", "ban"), ("captcha", "challenge"),
                             ("throttle", "rate_limit"), ("vendor-type", "deny")):
            for scenario, severity in (("CVE-exploit-scan", "critical"), ("attack", "high"),
                                       ("scan", "high"), ("other", "medium")):
                log = self.prepare("crowdsec", decision(type=kind, scenario=scenario)).log
                self.assertEqual((log.action, log.severity), (action, severity))

    def test_crowdsec_defaults_and_unknown_timestamp_fields(self):
        log = self.prepare("crowdsec", {"value": "2001:db8::2", "type": "ban"}).log
        self.assertEqual(log.reason, "Unknown scenario")
        self.assertEqual(log.metadata, {"decision_id": None, "duration": "", "scope": "Ip",
                                       "scenario": "", "origin": ""})
        log = self.prepare("crowdsec", decision(timestamp="ignored", captured_at=None,
                                               id={"vendor": [1, "two"]})).log
        self.assertEqual(log.timestamp, self.trusted_time)
        self.assertEqual(log.metadata["decision_id"], {"vendor": [1, "two"]})

    def test_fail2ban_formats_actions_jails_and_duration(self):
        for timestamp in (None, "2026-10-18 12:34:56,123", "2026-10-18 12:34:56"):
            for action, expected in (("bAn", ("ban", "high")), ("UNBAN", ("allow", "low"))):
                raw = fail2ban(timestamp=timestamp, action=action, duration="3600s")
                log = self.prepare("fail2ban", "  " + raw + "\n").log
                self.assertEqual((log.action, log.severity), expected)
                self.assertEqual(log.reason, "SSH Brute Force")
                self.assertEqual(log.raw_log, raw)
                self.assertEqual(log.metadata, {"jail": "sshd", "fail2ban_action": action,
                                               "duration_seconds": 3600})
        log = self.prepare("fail2ban", fail2ban(jail="vendor-jail")).log
        self.assertEqual((log.reason, log.metadata["duration_seconds"]), ("Fail2ban: vendor-jail", None))

    def test_nullable_and_unmapped_fields_keep_model_defaults(self):
        for source, message in self.sources:
            log = self.prepare(source, message()).log
            for name in ("dst_ip", "dst_port", "latitude", "longitude", "geo_enriched_at", "deleted_at"):
                self.assertIsNone(getattr(log, name))
            for name in ("country_code", "country_name", "city", "region", "timezone", "asn", "isp", "org"):
                self.assertEqual(getattr(log, name), "")
            self.assertFalse(log.geo_enriched)
            if source != "haproxy":
                self.assertIsNone(log.src_port)
            if source in ("crowdsec", "fail2ban"):
                self.assertEqual((log.method, log.path, log.user_agent), ("", "", ""))
                self.assertEqual((log.status_code, log.bytes_sent), (None, None))
            else:
                self.assertEqual(log.reason, "")

    def test_server_name_and_authenticated_ownership_ignore_payload_identity(self):
        foreign = "3a16bcde-a629-4a73-a87b-53e8753f9758"
        for source, message in self.sources:
            for host in ("unknown", "å" * 255, " host "):
                plan = self.prepare(data={
                    "source_type": source, "message": message(), "server_name": host,
                    "organization_uuid": foreign, "organization_id": foreign,
                    "organization": foreign, "agent_uuid": foreign, "delivery_id": foreign,
                    "log_id": foreign, "timestamp": "ignored", "src_ip": "spoofed",
                    "metadata": {"spoofed": True}, "action": "ban", "source_host": "spoofed",
                })
                self.assertEqual(plan.log.organization_id, self.organization_uuid)
                self.assertEqual((plan.server_name, plan.log.source_host), (host, host))
                self.assertNotEqual(str(plan.log.id), foreign)
                self.assertNotIn(b"spoofed", plan.response_body)
                self.assertNotIn("spoofed", plan.log.metadata)
                self.assert_receipt(plan)
            self.assertEqual(self.prepare(source, message()).log.source_host, "unknown")
            for host in (None, "", "x" * 256, True, 1, [], {}):
                self.assert_invalid(data={"source_type": source, "message": message(), "server_name": host})
            other = UUID(foreign)
            self.assertEqual(self.prepare(source, message(), organization_uuid=other).log.organization_id, other)

    def test_root_source_and_required_message_validation(self):
        for data in (None, [], "text", 1, True, {}, {"message": nginx()}):
            self.assert_invalid(raw_body=json.dumps(data).encode())
        for source in (None, "", "unknown", "NGINX", " nginx", True, 1, [], {}):
            self.assert_invalid(data={"source_type": source, "message": nginx()})
        for source, _ in self.sources:
            self.assert_invalid(data={"source_type": source})

    def test_invalid_single_messages_are_whole_request_errors(self):
        for source, _ in self.sources:
            bad = [None, True, 1, [], {}, "", " \t\n", "private unparseable text"]
            if source != "crowdsec":
                bad += [decision()]
            else:
                bad += [json.dumps(decision()), {"value": "192.0.2.1"}, {"type": "ban"}]
            for message in bad:
                with self.subTest(source=source, message=message):
                    self.assert_invalid(data={"source_type": source, "message": message})

    def test_batches_and_crowdsec_envelopes_are_not_generic_messages(self):
        for source, message in self.sources:
            for data in ([{"source_type": source, "message": message()}],
                         {"source_type": source, "log": message()},
                         {"source_type": source, "logs": [message()]},
                         {"source_type": source, "messages": [message()]},
                         {"source_type": source, "message": [message()]},
                         {"source_type": source, "message": [message()] * 1001}):
                self.assert_invalid(raw_body=json.dumps(data).encode())
        for data in ({"source_type": "crowdsec", "decisions": [decision()]},
                     {"source_type": "crowdsec", "value": "192.0.2.1", "type": "ban"},
                     {"source_type": "crowdsec", "message": {"decisions": [decision()]}},
                     {"source_type": "crowdsec", "message": {**decision(), "decisions": [decision()]}}):
            self.assert_invalid(data=data)

    def test_invalid_explicit_timestamps_never_fall_back(self):
        for source, line in self.sources[:2]:
            for timestamp in ("", "bad", "31/Feb/2026:12:34:56", "18/Oct/2026:25:34:56",
                              "18/Oct/2026:12:34:60", "18/Oct/2026:12:34:56 +2400",
                              "18/Oct/2026:12:34:56 +1260", "01/Jan/0001:00:00:00 +0100",
                              "31/Dec/9999:23:59:59 -0100", "18/Oct/2026:12:34:56.1234567"):
                self.assert_invalid(source=source, message=line(timestamp=timestamp))
        for timestamp in ("bad", "2026-02-31 12:34:56", "2026-10-18 25:00:00",
                          "2026-10-18 12:34:60", "2026-10-18 12:34:56.1234567",
                          "2026-10-18 12:34:56+2400", "2026-10-18 12:34:56 +12:60",
                          "2026-10-18 12:34:56 +0200 -0500", "2026-10-18 12:34:56 UTC",
                          "0001-01-01 00:00:00+0100", "9999-12-31 23:59:59-0100"):
            self.assert_invalid(source="fail2ban", message=fail2ban(timestamp=timestamp))

    def test_timestamp_offsets_fractions_and_utc_defaults(self):
        for source, line in self.sources[:2]:
            fraction = ".123456" if source == "haproxy" else ""
            for offset, hour, minute in (("+0530", 7, 4), ("-0200", 14, 34), ("+0000", 12, 34)):
                log = self.prepare(source, line(timestamp="18/Oct/2026:12:34:56" + fraction + " " + offset)).log
                self.assertEqual(log.timestamp, datetime(2026, 10, 18, hour, minute, 56, tzinfo=timezone.utc))
                self.assertIs(log.timestamp.tzinfo, timezone.utc)
        for fraction in ("", ",1", ",123", ".123456"):
            log = self.prepare("fail2ban", fail2ban(timestamp="2026-10-18 12:34:56" + fraction + "+0530")).log
            self.assertEqual(log.timestamp, datetime(2026, 10, 18, 7, 4, 56, tzinfo=timezone.utc))
        for source, message in (("crowdsec", decision()), ("fail2ban", fail2ban(timestamp=None))):
            log = self.prepare(source, message, trusted_time=self.trusted_time.astimezone(
                timezone(timedelta(hours=5, minutes=30)),
            )).log
            self.assertEqual(log.timestamp, self.trusted_time)
            self.assertIs(log.timestamp.tzinfo, timezone.utc)

    @override_settings(TIME_ZONE="Europe/Stockholm")
    def test_local_times_use_configured_zone_and_reject_dst_gaps_and_folds(self):
        for source, line in (self.sources[0], self.sources[1], self.sources[3]):
            times = (("2026-03-29 02:30:00", "2026-10-25 02:30:00") if source == "fail2ban"
                     else ("29/Mar/2026:02:30:00", "25/Oct/2026:02:30:00"))
            for timestamp in times:
                self.assert_invalid(source=source, message=line(timestamp=timestamp))
            timestamp = "2026-10-18 12:34:56" if source == "fail2ban" else "18/Oct/2026:12:34:56"
            self.assertEqual(self.prepare(source, line(timestamp=timestamp)).log.timestamp,
                             datetime(2026, 10, 18, 10, 34, 56, tzinfo=timezone.utc))
            timestamp = "2026-10-25 02:30:00+0200" if source == "fail2ban" else "25/Oct/2026:02:30:00 +0200"
            self.assertEqual(self.prepare(source, line(timestamp=timestamp)).log.timestamp,
                             datetime(2026, 10, 25, 0, 30, 0, tzinfo=timezone.utc))

    def test_mapped_text_character_limits_are_inclusive_without_truncation(self):
        for source, line in self.sources[:2]:
            for key, field, limit in (("method", "method", 10), ("path", "path", 2048),
                                      *((("agent", "user_agent", 512),) if source == "nginx" else ())):
                self.assertEqual(getattr(self.prepare(source, line(**{key: "å" * limit})).log, field), "å" * limit)
                self.assert_invalid(source=source, message=line(**{key: "å" * (limit + 1)}))
        self.assertEqual(self.prepare("crowdsec", decision(scenario="å" * 255)).log.reason, "å" * 255)
        self.assert_invalid(source="crowdsec", message=decision(scenario="å" * 256))
        self.assertEqual(len(self.prepare("fail2ban", fail2ban(jail="å" * 245)).log.reason), 255)
        self.assert_invalid(source="fail2ban", message=fail2ban(jail="å" * 246))

    def test_invalid_ips_ports_and_numeric_boundaries(self):
        invalid_ips = ("999.1.2.3", "host.example", "192.0.2.1/24", "fe80::1%eth0")
        for source, line in self.sources[:2]:
            for ip in invalid_ips:
                self.assert_invalid(source=source, message=line(ip=ip))
            for value in ("-1", str(2**31), "true", "1.5", "9" * 5000):
                self.assert_invalid(source=source, message=line(status=value))
            for value in ("-1", str(2**63), "null", "1.5", "9" * 5000):
                self.assert_invalid(source=source, message=line(size=value))
            for status, size in (("0", "0"), (str(2**31 - 1), str(2**63 - 1))):
                log = self.prepare(source, line(status=status, size=size)).log
                self.assertEqual((log.status_code, log.bytes_sent), (int(status), int(size)))
        for value in ("-1", "65536", str(2**31), "1.5", "9" * 5000):
            self.assert_invalid(source="haproxy", message=haproxy(port=value))
        for value in ("0", "65535"):
            self.assertEqual(self.prepare("haproxy", haproxy(port=value)).log.src_port, int(value))
        for source, make in (("crowdsec", lambda ip: decision(value=ip)), ("fail2ban", lambda ip: fail2ban(ip=ip))):
            for ip in invalid_ips:
                self.assert_invalid(source=source, message=make(ip))
        for source, make in (("nginx", lambda ip: nginx(ip=ip)), ("haproxy", lambda ip: haproxy(ip=ip)),
                             ("crowdsec", lambda ip: decision(value=ip)), ("fail2ban", lambda ip: fail2ban(ip=ip))):
            self.assertEqual(self.prepare(source, make("2001:db8::2")).log.src_ip, "2001:db8::2")
        for duration in ("-1s", f"{2**63}s", "abc", "1.5s", "9" * 5000 + "s"):
            self.assert_invalid(source="fail2ban", message=fail2ban(duration=duration))
        for duration in (0, 2**63 - 1):
            self.assertEqual(self.prepare("fail2ban", fail2ban(duration=f"{duration}s")).log.metadata["duration_seconds"], duration)

    def test_crowdsec_required_and_optional_field_types(self):
        for name in ("type", "value", "scenario", "origin", "duration", "scope"):
            for value in (None, True, 1, [], {}):
                self.assert_invalid(source="crowdsec", message=decision(**{name: value}))
        self.assert_invalid(source="crowdsec", message=decision(type=""))

    def test_strict_json_and_unicode_validation_including_ignored_fields(self):
        bodies = [b"", b" ", b"{", b'{"message":}', b'{} trailing', b'\xef\xbb\xbf{}',
                  b'{"message":"\xff"}', b'{"message":"\xc0\xaf"}', b'\xff\xfe{\x00}\x00',
                  b'{"source_type":"nginx","source_type":"fail2ban"}',
                  b'{"message":"a","message":"b"}']
        prefix = json.dumps({"source_type": "nginx", "message": nginx()})[:-1].encode()
        bodies += [prefix + b',"extra":{"a":1,"\\u0061":2}}',
                   prefix + b',"message":"duplicate"}']
        for token in (b"NaN", b"Infinity", b"-Infinity", b"1e309", b"-1e999999"):
            bodies.append(prefix + b',"extra":[' + token + b']}')
        for key, value in (("text", "\x00"), ("\x00", "value"), ("text", "\ud800"),
                           ("text", "\udfff"), ("\ud800", "value")):
            bodies.append(json.dumps({"source_type": "nginx", "message": nginx(), "extra": [{key: value}]}).encode())
        bodies.append(prefix + b',"extra":' + b'[' * 10000 + b'0' + b']' * 10000 + b'}')
        limit = sys.get_int_max_str_digits()
        if limit:
            bodies.append(prefix + b',"extra":' + b'9' * (limit + 1) + b'}')
        for body in bodies:
            self.assert_invalid(raw_body=body)
        self.assert_receipt(self.prepare(data={"source_type": "nginx", "message": nginx(),
                                               "extra": {"text": "å ☃ 😀", "large": 10**400, "float": 1e308}}))

    def test_raw_body_limit_is_inclusive(self):
        body = json.dumps({"source_type": "nginx", "message": nginx()}).encode()
        maximum = body + b" " * (1048576 - len(body))
        self.assert_receipt(self.prepare(raw_body=maximum))
        self.assert_invalid(raw_body=maximum + b" ", status=413, code="payload_too_large")
        self.assert_invalid(raw_body=b"x" * 1048577, status=413, code="payload_too_large")

    def test_oversized_generated_acknowledgment_is_an_internal_error(self):
        body = json.dumps({"source_type": "nginx", "message": nginx()}).encode()
        with patch("apps.ingest.generic_v2.json.dumps", return_value="x" * 65537):
            with self.assertRaisesMessage(RuntimeError, "Generic log acknowledgment too large"):
                self.prepare(raw_body=body)

    def test_adversarial_text_and_trailing_garbage_are_bounded_errors(self):
        cases = (("haproxy", '192.0.2.1:123 [18/Oct/2026:12:34:56] front ' + "/" * 32768),
                 ("fail2ban", "[" * 65536 + "sshd] Ban 192.0.2.1"))
        for source, message in cases:
            started = perf_counter()
            self.assert_invalid(source=source, message=message)
            self.assertLess(perf_counter() - started, 2)
        for source, line in self.sources[:2]:
            self.assert_invalid(source=source, message=line() + " private trailing garbage")

    def test_result_is_frozen_unsaved_and_has_finalized_defaults(self):
        for source, message in self.sources:
            plan = self.prepare(source, message())
            with self.assertRaises(FrozenInstanceError):
                plan.response_body = b"changed"
            log = plan.log
            self.assertTrue(log._state.adding)
            self.assertIsNone(log._state.db)
            self.assertEqual(log._state.fields_cache, {})
            self.assertIsInstance(log.id, UUID)
            self.assertEqual(log.id.version, 4)
            self.assertEqual((log.created_at, log.updated_at), (self.trusted_time, self.trusted_time))
            self.assertFalse(hasattr(plan, "persist"))
            self.assertFalse(hasattr(plan, "rejected"))

    def test_invalid_trusted_context_is_a_caller_error(self):
        for changes in ({"organization_uuid": str(self.organization_uuid)}, {"organization_uuid": None},
                        {"delivery_uuid": str(self.delivery_uuid)}, {"delivery_uuid": UUID(int=0)},
                        {"trusted_time": None}, {"trusted_time": 1792238400},
                        {"trusted_time": self.trusted_time.replace(tzinfo=None)},
                        {"trusted_time": datetime(1, 1, 1, tzinfo=timezone(timedelta(hours=1)))},
                        {"raw_body": "not bytes"}):
            with self.assertRaisesMessage(ValueError, "Invalid log preparation input") as raised:
                self.prepare(**changes)
            self.assertNotIsInstance(raised.exception, LogValidationError)
        with self.assertRaises(TypeError):
            prepare_generic_log_v2(raw_body=b'{}', organization_uuid=self.organization_uuid,
                                   delivery_uuid=self.delivery_uuid)

    def test_acknowledgment_is_deterministic_for_the_finalized_id_and_trusted_time(self):
        log_id = UUID("123e4567-e89b-42d3-a456-426614174001")
        with patch.object(SecurityLog._meta.get_field("id"), "get_default", return_value=log_id):
            first = self.prepare("crowdsec", decision())
            second = self.prepare("crowdsec", decision(), trusted_time=self.trusted_time.astimezone(
                timezone(timedelta(hours=5, minutes=30)),
            ))
        self.assertEqual(first.response_body, second.response_body)
        self.assertEqual(second.response_body,
                         b'{"delivery_id":"123e4567-e89b-42d3-a456-426614174000",'
                         b'"result":"accepted","accepted_count":1,"rejected":[],"log_id":"'
                         b'123e4567-e89b-42d3-a456-426614174001"}')
        self.assertEqual(second.log.timestamp, self.trusted_time)

    def test_preparation_has_no_database_or_external_effects_or_worker_clock(self):
        targets = ("django.db.transaction.atomic", "django.db.transaction.on_commit", "socket.socket",
                   "django.utils.timezone.now", "apps.logs.tasks.enrich_log_with_geoip.delay",
                   "apps.logs.tasks.enqueue_geoip_enrichment",
                   "apps.logs.services.server_discovery.ServerDiscoveryService.discover_or_update_server",
                   "apps.ingest.parsers.nginx.NginxParser.parse", "apps.ingest.parsers.haproxy.HAProxyParser.parse",
                   "apps.ingest.parsers.crowdsec.CrowdSecParser.parse", "apps.ingest.parsers.fail2ban.Fail2banParser.parse")
        with ExitStack() as stack:
            stack.enter_context(patch.object(SecurityLog, "save", side_effect=AssertionError("Saved log")))
            for target in targets:
                stack.enter_context(patch(target, side_effect=AssertionError(target)))
            for source, message in self.sources:
                self.assert_receipt(self.prepare(source, message()))
                self.assert_invalid(data={"source_type": source, "message": None})
                self.assert_invalid(source=source, message="private invalid message")
            self.assert_receipt(self.prepare("fail2ban", fail2ban(timestamp=None)))

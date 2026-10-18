"""Pure CrowdSec/Fail2ban preparation, without HTTP or persistence activation."""
from contextlib import ExitStack
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
import json
import sys
from time import perf_counter
from unittest.mock import patch
from uuid import UUID

from django.test import SimpleTestCase, override_settings

from apps.ingest import logs_v2
from apps.ingest.logs_v2 import LogValidationError
from apps.ingest.receipt_service import PreparedDelivery, _validate_plan
from apps.logs.models import SecurityLog


def decision(**changes):
    return {"id": 1234, "duration": "4h", "origin": "cscli",
            "scenario": "crowdsecurity/http-bad-user-agent", "scope": "Ip",
            "type": "ban", "value": "192.0.2.10", **changes}


def fail2ban(*, timestamp="2026-10-18 12:34:56,123", jail="sshd", action="Ban",
             ip="192.0.2.11", duration=None):
    prefix = "" if timestamp is None else f"{timestamp} fail2ban.actions [1234]: NOTICE "
    suffix = "" if duration is None else f" (duration: {duration})"
    return f"{prefix}[{jail}] {action} {ip}{suffix}"


@override_settings(TIME_ZONE="UTC", ENABLE_GEO_LOOKUP=True)
class SecurityLogV2PreparationTests(SimpleTestCase):
    organization_uuid = UUID("b4593898-f1ac-4b02-b290-5a17fc44aa0d")
    delivery_uuid = UUID("123e4567-e89b-42d3-a456-426614174000")
    trusted_time = datetime(2026, 10, 18, 13, 0, 0, 123456, tzinfo=timezone.utc)
    routes = ("crowdsec", "fail2ban")

    def prepare(self, source="crowdsec", data=None, raw_body=None, **changes):
        if raw_body is None:
            if data is None:
                data = {"decisions": [decision()]} if source == "crowdsec" else {"log": fail2ban()}
            raw_body = json.dumps(data).encode()
        return getattr(logs_v2, f"prepare_{source}_v2")(**{
            "raw_body": raw_body, "organization_uuid": self.organization_uuid,
            "delivery_uuid": self.delivery_uuid, "trusted_time": self.trusted_time, **changes,
        })

    def codes(self, plan):
        return [(item.index, item.code) for item in plan.rejected]

    def assert_invalid(self, source="crowdsec", *, status=400, code="invalid_payload", **kwargs):
        with self.assertRaises(LogValidationError) as raised:
            self.prepare(source, **kwargs)
        self.assertEqual((raised.exception.http_status, raised.exception.code), (status, code))
        self.assertEqual(str(raised.exception), code)

    def assert_receipt(self, plan, source):
        receipt = PreparedDelivery(plan.http_status, plan.response_body, lambda **kwargs: len(plan.logs))
        self.assertEqual(_validate_plan(receipt, self.delivery_uuid, f"/api/v1/ingest/{source}/"), len(plan.logs))

    def test_crowdsec_realistic_fields_and_metadata(self):
        member = decision()
        log = self.prepare(data={"decisions": [member], "server_name": "edge"}).logs[0]
        self.assertEqual((log.source_type, log.source_host, log.src_ip), ("crowdsec", "edge", "192.0.2.10"))
        self.assertEqual((log.action, log.severity, log.reason),
                         ("ban", "medium", "crowdsecurity/http-bad-user-agent"))
        self.assertEqual(log.metadata, {"decision_id": 1234, "duration": "4h", "scope": "Ip",
                                       "scenario": "crowdsecurity/http-bad-user-agent", "origin": "cscli"})
        self.assertEqual(log.raw_log, json.dumps(member))
        self.assertEqual(log.timestamp, self.trusted_time)

    def test_crowdsec_all_envelopes_and_exact_accepted_bytes(self):
        member = decision()
        for data, count in ((member, 1), ([member], 1), ({"decisions": [member]}, 1),
                            ([member, decision(value="2001:db8::2")], 2)):
            with self.subTest(data=data):
                plan = self.prepare(data=data)
                self.assertEqual(len(plan.logs), count)
                self.assertEqual(plan.server_name, "unknown")
                self.assertEqual(plan.http_status, 202)
                self.assertEqual(plan.response_body,
                                 b'{"delivery_id":"123e4567-e89b-42d3-a456-426614174000",'
                                 b'"result":"accepted","accepted_count":' + str(count).encode()
                                 + b',"rejected":[]}')
                self.assert_receipt(plan, "crowdsec")
        plan = self.prepare(data=[member, decision(value="2001:db8::2")])
        self.assertEqual([log.src_ip for log in plan.logs], ["192.0.2.10", "2001:db8::2"])

    def test_crowdsec_ambiguous_and_empty_envelopes_are_structural_errors(self):
        for data in (None, "text", 1, True, [], {}, {"server_name": "edge"},
                     {"decisions": []}, {"decisions": None}, {"decisions": {}},
                     {"decisions": "[]"}, {"decisions": True}):
            with self.subTest(data=data):
                self.assert_invalid(raw_body=json.dumps(data).encode())
        for key in ("value", "type", "scenario"):
            self.assert_invalid(data={"decisions": [decision()], key: None})

    def test_crowdsec_missing_fields_and_nonobjects_are_invalid_members(self):
        members = [None, True, 1, [], "private decision text", json.dumps(decision()), {},
                   {"value": "192.0.2.1"}, {"type": "ban"}, {"scenario": "scan"}]
        plan = self.prepare(data={"decisions": members})
        self.assertEqual(plan.logs, ())
        self.assertEqual(self.codes(plan), [(i, "invalid_member") for i in range(len(members))])
        self.assertEqual(json.loads(plan.response_body)["result"], "rejected")
        self.assert_receipt(plan, "crowdsec")

    def test_crowdsec_action_and_severity_mappings(self):
        for kind, action in (("ban", "ban"), ("BAN", "ban"), ("captcha", "challenge"),
                             ("throttle", "rate_limit"), ("future-type", "deny")):
            for scenario, severity in (("CVE-2026-exploit-scan", "critical"),
                                       ("http-ATTACK", "high"), ("port-scan", "high"),
                                       ("ssh-bf", "medium"), ("", "medium")):
                with self.subTest(kind=kind, scenario=scenario):
                    log = self.prepare(data=decision(type=kind, scenario=scenario)).logs[0]
                    self.assertEqual((log.action, log.severity, log.reason), (action, severity, scenario))

    def test_crowdsec_optional_defaults_types_and_unknown_timestamp_fields(self):
        log = self.prepare(data={"value": "192.0.2.1", "type": "ban"}).logs[0]
        self.assertEqual(log.reason, "Unknown scenario")
        self.assertEqual(log.metadata, {"decision_id": None, "duration": "", "scope": "Ip",
                                       "scenario": "", "origin": ""})
        for key in ("type", "scenario", "origin", "duration", "scope", "value"):
            for value in (None, True, 1, [], {}):
                with self.subTest(key=key, value=value):
                    self.assertEqual(self.codes(self.prepare(data=decision(**{key: value}))), [(0, "invalid_field")])
        self.assertEqual(self.codes(self.prepare(data=decision(type=""))), [(0, "invalid_field")])
        log = self.prepare(data=decision(timestamp="unrecognized", captured_at=None,
                                         id={"vendor": [1, "two"]})).logs[0]
        self.assertEqual(log.timestamp, self.trusted_time)
        self.assertEqual(log.metadata["decision_id"], {"vendor": [1, "two"]})

    def test_crowdsec_mixed_batch_indices_and_exact_acknowledgment(self):
        plan = self.prepare(data={"decisions": [decision(), None, decision(value="invalid secret"),
                                                 decision(value="2001:db8::2")]})
        self.assertEqual([log.src_ip for log in plan.logs], ["192.0.2.10", "2001:db8::2"])
        self.assertEqual(self.codes(plan), [(1, "invalid_member"), (2, "invalid_field")])
        self.assertEqual(plan.response_body,
                         b'{"delivery_id":"123e4567-e89b-42d3-a456-426614174000",'
                         b'"result":"partial","accepted_count":2,"rejected":['
                         b'{"index":1,"code":"invalid_member"},{"index":2,"code":"invalid_field"}]}')
        self.assert_receipt(plan, "crowdsec")

    def test_crowdsec_fully_rejected_acknowledgment_is_exact(self):
        plan = self.prepare(data={"decisions": [None, decision(value="private invalid IP")]})
        self.assertEqual(plan.logs, ())
        self.assertEqual(plan.http_status, 202)
        self.assertEqual(plan.response_body,
                         b'{"delivery_id":"123e4567-e89b-42d3-a456-426614174000",'
                         b'"result":"rejected","accepted_count":0,"rejected":['
                         b'{"index":0,"code":"invalid_member"},{"index":1,"code":"invalid_field"}]}')
        self.assert_receipt(plan, "crowdsec")

    def test_fail2ban_realistic_full_short_and_duration_formats(self):
        members = [fail2ban(), fail2ban(timestamp=None),
                   "2024-01-01 12:00:00 fail2ban.actions: [nginx] Ban 192.168.1.100 (duration: 3600s)"]
        plan = self.prepare("fail2ban", data={"logs": members, "server_name": "edge"})
        self.assertEqual(len(plan.logs), 3)
        first, short, duration = plan.logs
        self.assertEqual((first.source_type, first.source_host, first.src_ip), ("fail2ban", "edge", "192.0.2.11"))
        self.assertEqual((first.action, first.severity, first.reason), ("ban", "high", "SSH Brute Force"))
        self.assertEqual(first.timestamp, datetime(2026, 10, 18, 12, 34, 56, tzinfo=timezone.utc))
        self.assertEqual(short.timestamp, self.trusted_time)
        self.assertEqual(first.metadata, {"jail": "sshd", "fail2ban_action": "Ban", "duration_seconds": None})
        self.assertEqual(duration.metadata, {"jail": "nginx", "fail2ban_action": "Ban", "duration_seconds": 3600})
        self.assertEqual(duration.reason, "Fail2ban: nginx")
        self.assertEqual(first.raw_log, members[0])
        self.assert_receipt(plan, "fail2ban")

    def test_fail2ban_actions_jail_mappings_and_whitespace(self):
        jails = {"sshd": "SSH Brute Force", "nginx-limit-req": "Nginx Rate Limit",
                 "nginx-botsearch": "Nginx Bot Search", "apache-auth": "Apache Authentication",
                 "dovecot": "Dovecot Mail", "postfix": "Postfix SMTP", "SSHD": "Fail2ban: SSHD"}
        for jail, reason in jails.items():
            for action, expected in (("bAn", ("ban", "high")), ("UNBAN", ("allow", "low"))):
                raw = fail2ban(jail=jail, action=action)
                log = self.prepare("fail2ban", data={"log": "  " + raw + "\n"}).logs[0]
                self.assertEqual((log.action, log.severity), expected)
                self.assertEqual(log.reason, reason)
                self.assertEqual(log.metadata["fail2ban_action"], action)
                self.assertEqual(log.raw_log, raw)

    def test_fail2ban_single_mixed_and_fully_rejected_exact_bytes(self):
        cases = [([fail2ban()], "accepted", 1, b'[]'),
                 ([fail2ban(), None, "private parser text", fail2ban(action="Unban")], "partial", 2,
                  b'[{"index":1,"code":"invalid_member"},{"index":2,"code":"parse_error"}]'),
                 ([None, "private parser text"], "rejected", 0,
                  b'[{"index":0,"code":"invalid_member"},{"index":1,"code":"parse_error"}]')]
        for members, result, count, rejected in cases:
            plan = self.prepare("fail2ban", data={"logs": members})
            self.assertEqual(plan.response_body,
                             b'{"delivery_id":"123e4567-e89b-42d3-a456-426614174000","result":"'
                             + result.encode() + b'","accepted_count":' + str(count).encode()
                             + b',"rejected":' + rejected + b'}')
            self.assertEqual(plan.http_status, 202)
            self.assert_receipt(plan, "fail2ban")
        self.assertEqual(self.prepare("fail2ban", data={"log": fail2ban()}).response_body,
                         self.prepare("fail2ban", data={"logs": [fail2ban()]}).response_body)

    def test_fail2ban_structural_and_member_shape_errors(self):
        for data in (None, [], "text", True, 1, {}, {"log": "x", "logs": []},
                     {"logs": []}, {"logs": None}, {"logs": "x"}, {"logs": {}}, {"logs": True}):
            self.assert_invalid("fail2ban", raw_body=json.dumps(data).encode())
        for member in (None, True, 1, [], {}, "", " \t\n"):
            plan = self.prepare("fail2ban", data={"log": member})
            self.assertEqual(self.codes(plan), [(0, "invalid_member")])
            self.assert_receipt(plan, "fail2ban")

    def test_fail2ban_explicit_invalid_timestamps_never_default(self):
        for timestamp in ("bad", "2026-02-31 12:34:56", "2026-10-18 25:00:00",
                          "2026-10-18 12:34:60", "0000-01-01 00:00:00", "10000-01-01 00:00:00",
                          "2026-10-18 12:34:56,", "2026-10-18 12:34:56.1234567",
                          "2026-10-18 12:34:56+2400", "2026-10-18 12:34:56 +12:60",
                          "2026-10-18 12:34:56+not-an-offset",
                          "0001-01-01 00:00:00+0100", "9999-12-31 23:59:59-0100"):
            with self.subTest(timestamp=timestamp):
                plan = self.prepare("fail2ban", data={"log": fail2ban(timestamp=timestamp)})
                self.assertEqual(self.codes(plan), [(0, "invalid_timestamp")])

    def test_fail2ban_fractions_offsets_and_representable_boundaries(self):
        for fraction in ("", ",1", ",123", ".123456"):
            for offset, hour, minute in (("Z", 12, 34), ("+0530", 7, 4), (" -02:00", 14, 34)):
                log = self.prepare("fail2ban", data={"log": fail2ban(
                    timestamp="2026-10-18 12:34:56" + fraction + offset,
                )}).logs[0]
                self.assertEqual(log.timestamp, datetime(2026, 10, 18, hour, minute, 56, tzinfo=timezone.utc))
                self.assertIs(log.timestamp.tzinfo, timezone.utc)
        for timestamp, expected in (("0001-01-01 00:00:00Z", datetime.min.replace(tzinfo=timezone.utc)),
                                    ("9999-12-31 23:59:59Z", datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone.utc))):
            self.assertEqual(self.prepare("fail2ban", data={"log": fail2ban(timestamp=timestamp)}).logs[0].timestamp, expected)

    def test_fail2ban_does_not_discard_explicit_timestamp_tokens(self):
        for timestamp in ("2026-10-18 12:34:56 +0200 -0500", "2026-10-18 12:34:56 UTC",
                          "2026-10-18 12:34:56 .1234567", "2026-10-18 12:34:56 ,123",
                          "2026-10-18 12:34:56 Z +0100"):
            with self.subTest(timestamp=timestamp):
                plan = self.prepare("fail2ban", data={"log": fail2ban(timestamp=timestamp)})
                self.assertEqual(self.codes(plan), [(0, "invalid_timestamp")])

    @override_settings(TIME_ZONE="Europe/Stockholm")
    def test_fail2ban_local_time_dst_gaps_folds_and_explicit_offsets(self):
        for timestamp in ("2026-03-29 02:30:00", "2026-10-25 02:30:00"):
            self.assertEqual(self.codes(self.prepare("fail2ban", data={"log": fail2ban(timestamp=timestamp)})),
                             [(0, "invalid_timestamp")])
        for timestamp, expected in (("2026-10-18 12:34:56", datetime(2026, 10, 18, 10, 34, 56, tzinfo=timezone.utc)),
                                    ("2026-10-25 02:30:00+0200", datetime(2026, 10, 25, 0, 30, tzinfo=timezone.utc))):
            self.assertEqual(self.prepare("fail2ban", data={"log": fail2ban(timestamp=timestamp)}).logs[0].timestamp, expected)

    def test_fail2ban_duration_bounds_and_explicit_invalid_values(self):
        for timestamp in (None, "2026-10-18 12:34:56"):
            for seconds in (0, 3600, 2**63 - 1):
                log = self.prepare("fail2ban", data={"log": fail2ban(timestamp=timestamp, duration=f"{seconds}s")}).logs[0]
                self.assertEqual(log.metadata["duration_seconds"], seconds)
            for duration in ("-1s", f"{2**63}s", "1.5s", "NaNs", "infs", "3600", "1h", "", "true", "9" * 5000 + "s"):
                with self.subTest(duration=duration[:30]):
                    plan = self.prepare("fail2ban", data={"log": fail2ban(timestamp=timestamp, duration=duration)})
                    self.assertEqual(self.codes(plan), [(0, "invalid_field")])

    def test_ips_are_complete_literals_for_both_routes(self):
        for source in self.routes:
            for ip in ("999.1.2.3", "192.0.2.1suffix", "192.0.2.1/24", "192.00.2.1", "host.example",
                       "fe80::1%eth0", "[2001:db8::1]", "", "1" * 40):
                data = decision(value=ip) if source == "crowdsec" else {"log": fail2ban(ip=ip)}
                # Empty Fail2ban IP has no token, so its line cannot be parsed.
                code = "parse_error" if source == "fail2ban" and not ip else "field_too_long" if len(ip) > 39 else "invalid_field"
                self.assertEqual(self.codes(self.prepare(source, data=data)), [(0, code)])
            for ip in ("0.0.0.0", "255.255.255.255", "::", "2001:db8::1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"):
                data = decision(value=ip) if source == "crowdsec" else {"log": fail2ban(ip=ip)}
                self.assertEqual(self.prepare(source, data=data).logs[0].src_ip, ip)

    def test_model_reason_limits_use_characters_and_do_not_truncate(self):
        for length in (255, 256):
            plan = self.prepare(data=decision(scenario="å" * length))
            if length == 255:
                self.assertEqual(plan.logs[0].reason, "å" * length)
            else:
                self.assertEqual(self.codes(plan), [(0, "field_too_long")])
            jail = "å" * (length - len("Fail2ban: "))
            plan = self.prepare("fail2ban", data={"log": fail2ban(jail=jail)})
            if length == 255:
                self.assertEqual(plan.logs[0].reason, "Fail2ban: " + jail)
            else:
                self.assertEqual(self.codes(plan), [(0, "field_too_long")])

    def test_rejection_precedence(self):
        plan = self.prepare(data={"decisions": [None, {"scenario": "x" * 256},
                                                 decision(scenario="x" * 256, value=None, type=None),
                                                 decision(value=None)]})
        self.assertEqual(self.codes(plan), [(0, "invalid_member"), (1, "invalid_member"),
                                           (2, "field_too_long"), (3, "invalid_field")])
        members = [None, "junk " + "x" * 3000,
                   fail2ban(timestamp="2026-02-31 12:34:56", jail="x" * 256, ip="999.1.1.1", duration="-1s"),
                   fail2ban(jail="x" * 256, ip="999.1.1.1", duration="-1s"), fail2ban(duration="-1s")]
        plan = self.prepare("fail2ban", data={"logs": members})
        self.assertEqual(self.codes(plan), list(enumerate([
            "invalid_member", "parse_error", "invalid_timestamp", "field_too_long", "invalid_field",
        ])))

    def test_fail2ban_unrecognized_formats_are_not_partially_accepted(self):
        for line in ("private parser exception text", fail2ban() + " garbage", fail2ban() + " (duration: 1s) garbage",
                     "[sshd] Found 192.0.2.1", "[] Ban 192.0.2.1", "[[sshd] Ban 192.0.2.1",
                     "prefix [sshd] Ban 192.0.2.1", "[sshd]\nBan 192.0.2.1", fail2ban() + "\n" + fail2ban(),
                     fail2ban() + " [postfix] Unban 192.0.2.12"):
            with self.subTest(line=line):
                plan = self.prepare("fail2ban", data={"log": line})
                self.assertEqual(self.codes(plan), [(0, "parse_error")])
                self.assertNotIn(b"private", plan.response_body)

    def test_shared_host_validation_and_authenticated_ownership(self):
        for source in self.routes:
            for name in ("edge", "å" * 255, " host "):
                member = decision(organization_id="spoofed", source_host="spoofed")
                data = {"decisions": [member]} if source == "crowdsec" else {"log": fail2ban()}
                data.update(server_name=name, organization_uuid="spoofed", delivery_id="spoofed", source_type="nginx")
                plan = self.prepare(source, data=data)
                self.assertEqual((plan.server_name, plan.logs[0].source_host), (name, name))
                self.assertEqual(plan.logs[0].organization_id, self.organization_uuid)
                self.assertEqual(plan.logs[0].source_type, source)
                self.assertIn(str(self.delivery_uuid).encode(), plan.response_body)
            for name in (None, "", "x" * 256, True, 1, [], {}):
                data = {"decisions": [None]} if source == "crowdsec" else {"log": "bad"}
                self.assert_invalid(source, data={**data, "server_name": name})
        log = self.prepare(data=decision(server_name="single-host")).logs[0]
        self.assertEqual(log.source_host, "single-host")

    def test_strict_json_rejects_malformed_duplicate_unicode_and_nonfinite_values(self):
        bodies = [b"", b" ", b"{", b'{"log":}', b'{} trailing', b'{"x":"\xff"}',
                  b'{"x":"\xc0\xaf"}', b'\xff\xfe{\x00}\x00', b'{"a":1,"a":2}',
                  b'{"extra":{"a":1,"\\u0061":2}}', b'[{"value":"x","value":"y","type":"ban"}]']
        for token in (b"NaN", b"Infinity", b"-Infinity", b"1e309", b"-1e999999"):
            bodies.extend((b'{"extra":[' + token + b']}', b'[{"type":"ban","value":"192.0.2.1","id":' + token + b'}]'))
        for key, value in (("text", "\x00"), ("\x00", "value"), ("text", "\ud800"),
                           ("text", "\udfff"), ("\ud800", "value")):
            bodies.append(json.dumps({"unused": [{key: value}]}).encode())
            bodies.append(json.dumps([decision(id={key: value})]).encode())
        for source in self.routes:
            for body in bodies:
                with self.subTest(source=source, body=body):
                    self.assert_invalid(source, raw_body=body)
            data = {"decisions": [decision()]} if source == "crowdsec" else {"log": fail2ban()}
            prefix = json.dumps(data).encode()[:-1]
            invalid_extras = [b'"extra":{"a":1,"\\u0061":2}', b'"extra":"\xff"',
                              b'"extra":"\\u0000"', b'"extra":"\\ud800"', b'"\\udfff":0']
            invalid_extras.extend(b'"extra":' + token for token in (b"NaN", b"Infinity", b"-Infinity", b"1e309"))
            for extra in invalid_extras:
                with self.subTest(source=source, extra=extra):
                    self.assert_invalid(source, raw_body=prefix + b',' + extra + b'}')
            # A permissive decoder would silently accept the second selector value.
            selector = b'"decisions"' if source == "crowdsec" else b'"log"'
            value = json.dumps(data["decisions" if source == "crowdsec" else "log"]).encode()
            self.assert_invalid(source, raw_body=prefix + b',' + selector + b':' + value + b'}')

    def test_decoder_nesting_integer_limits_and_valid_unknown_json(self):
        for source in self.routes:
            data = {"decisions": [decision()]} if source == "crowdsec" else {"log": fail2ban()}
            prefix = json.dumps(data).encode()[:-1] + b',"extra":'
            self.assert_invalid(source, raw_body=prefix + b'[' * 10000 + b'0' + b']' * 10000 + b'}')
            limit = sys.get_int_max_str_digits()
            if limit:
                self.assert_invalid(source, raw_body=prefix + b'9' * (limit + 1) + b'}')
            data["extra"] = {"text": "å ☃ 😀", "large": 10**400, "float": 1e308}
            self.assertEqual(len(self.prepare(source, data=data).logs), 1)

    def test_request_size_is_inclusive_for_object_and_array_envelopes(self):
        for source, data in (("crowdsec", [decision()]), ("crowdsec", {"decisions": [decision()]}),
                             ("fail2ban", {"log": fail2ban()})):
            body = json.dumps(data).encode()
            maximum = body + b" " * (1048576 - len(body))
            self.assertEqual(len(self.prepare(source, raw_body=maximum).logs), 1)
            self.assert_invalid(source, raw_body=maximum + b" ", status=413, code="payload_too_large")

    def test_batch_and_receipt_limits_without_truncation(self):
        for source in self.routes:
            for accepted in (True, False):
                member = decision() if source == "crowdsec" else fail2ban()
                if not accepted:
                    member = decision(scenario="x" * 256) if source == "crowdsec" else fail2ban(timestamp="2026-02-31 00:00:00")
                data = {"decisions" if source == "crowdsec" else "logs": [member] * 1000}
                plan = self.prepare(source, data=data)
                self.assertEqual(len(plan.logs), 1000 if accepted else 0)
                self.assertEqual(len(plan.rejected), 0 if accepted else 1000)
                if accepted:
                    self.assertEqual(len({log.id for log in plan.logs}), 1000)
                else:
                    self.assertEqual([item.index for item in plan.rejected], list(range(1000)))
                self.assertLessEqual(len(plan.response_body), 65536)
                self.assert_receipt(plan, source)
                data["decisions" if source == "crowdsec" else "logs"].append(member)
                self.assert_invalid(source, data=data, status=413, code="payload_too_large")
        self.assert_invalid(data=[None] * 1001, status=413, code="payload_too_large")

    def test_results_are_unsaved_finalized_and_deterministic(self):
        for source in self.routes:
            data = [decision(), None] if source == "crowdsec" else {"logs": [fail2ban(timestamp=None), None]}
            first = self.prepare(source, data=data)
            second = self.prepare(source, data=data, trusted_time=self.trusted_time.astimezone(timezone(timedelta(hours=5, minutes=30))))
            self.assertEqual(first.response_body, second.response_body)
            self.assertIsInstance(first.logs, tuple)
            self.assertIsInstance(first.rejected, tuple)
            with self.assertRaises(FrozenInstanceError):
                first.server_name = "changed"
            with self.assertRaises(FrozenInstanceError):
                first.rejected[0].code = "changed"
            log = second.logs[0]
            self.assertTrue(log._state.adding)
            self.assertIsNone(log._state.db)
            self.assertIsInstance(log.id, UUID)
            self.assertEqual((log.timestamp, log.created_at, log.updated_at), (self.trusted_time,) * 3)
            self.assertIs(log.timestamp.tzinfo, timezone.utc)
            self.assertIsNone(log.deleted_at)
            self.assertFalse(hasattr(first, "persist"))

    def test_trusted_context_errors_are_not_client_validation_errors(self):
        for source in self.routes:
            for changes in ({"raw_body": "not bytes"}, {"organization_uuid": None},
                            {"organization_uuid": str(self.organization_uuid)},
                            {"delivery_uuid": str(self.delivery_uuid)}, {"delivery_uuid": UUID(int=0)},
                            {"trusted_time": None}, {"trusted_time": 1792238400},
                            {"trusted_time": self.trusted_time.replace(tzinfo=None)},
                            {"trusted_time": datetime(1, 1, 1, tzinfo=timezone(timedelta(hours=1)))}):
                with self.subTest(source=source, changes=changes):
                    with self.assertRaisesMessage(ValueError, "Invalid log preparation input") as raised:
                        self.prepare(source, **changes)
                    self.assertNotIsInstance(raised.exception, LogValidationError)
            with self.assertRaises(TypeError):
                getattr(logs_v2, f"prepare_{source}_v2")(
                    raw_body=b'{}', organization_uuid=self.organization_uuid, delivery_uuid=self.delivery_uuid,
                )

    def test_no_database_clock_or_external_side_effects(self):
        traps = ["django.db.transaction.atomic", "django.db.transaction.on_commit", "socket.socket",
                 "django.utils.timezone.now", "apps.logs.tasks.enrich_log_with_geoip.delay",
                 "apps.logs.tasks.enqueue_geoip_enrichment",
                 "apps.logs.services.server_discovery.ServerDiscoveryService.discover_or_update_server",
                 "apps.ingest.parsers.crowdsec.CrowdSecParser.parse", "apps.ingest.parsers.fail2ban.Fail2banParser.parse"]
        with ExitStack() as stack:
            stack.enter_context(patch.object(SecurityLog, "save", side_effect=AssertionError("Saved model")))
            for target in traps:
                stack.enter_context(patch(target, side_effect=AssertionError(target)))
            for source, data in (("crowdsec", [decision(), None, decision(value="bad")]),
                                 ("crowdsec", {"decisions": [None]}),
                                 ("fail2ban", {"logs": [fail2ban(), fail2ban(timestamp=None), None, "bad"]}),
                                 ("fail2ban", {"log": "bad"})):
                plan = self.prepare(source, data=data)
                self.assert_receipt(plan, source)

    def test_valid_field_mappings_match_legacy_parsers(self):
        from apps.ingest.parsers.crowdsec import CrowdSecParser
        from apps.ingest.parsers.fail2ban import Fail2banParser

        for source, parser, member in (("crowdsec", CrowdSecParser(), decision()),
                                        ("fail2ban", Fail2banParser(), fail2ban(duration="3600s"))):
            data = member if source == "crowdsec" else {"log": member}
            log = self.prepare(source, data=data).logs[0]
            legacy = parser.parse(member)
            for name in ("src_ip", "action", "severity", "reason", "raw_log", "metadata"):
                self.assertEqual(getattr(log, name), legacy[name])

    def test_adversarial_malformed_members_have_bounded_parse_time(self):
        members = ["[" * 65536 + "x", "[" + "a " * 32768 + "] Ban x trailing",
                   "2026-10-18 12:34:56 " + "[x] " * 16000 + "unfinished",
                   "[sshd]" + " " * 65536 + "Unknown 192.0.2.1",
                   "[sshd] Ban " + "1." * 32768 + " suffix",
                   "[sshd] Ban 192.0.2.1 (duration:" + " " * 65536 + "x"]
        for member in members:
            with self.subTest(length=len(member)):
                started = perf_counter()
                plan = self.prepare("fail2ban", data={"log": member})
                self.assertEqual(self.codes(plan), [(0, "parse_error")])
                self.assertLess(perf_counter() - started, 2)
        started = perf_counter()
        plan = self.prepare(data=[decision(value="a" * 65536, scenario="x" * 65536)])
        self.assertEqual(self.codes(plan), [(0, "field_too_long")])
        self.assertLess(perf_counter() - started, 2)

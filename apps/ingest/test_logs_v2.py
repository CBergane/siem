"""Pure dedicated log preparations; HTTP v2 remains inactive."""
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
import json
import sys
from time import perf_counter
from unittest.mock import patch
from uuid import UUID

from django.test import SimpleTestCase, override_settings

from apps.ingest.logs_v2 import (
    LogValidationError, prepare_haproxy_v2, prepare_nginx_v2,
)
from apps.ingest.receipt_service import PreparedDelivery, _validate_plan
from apps.logs.models import SecurityLog


def nginx(*, ip="192.0.2.10", timestamp="18/Oct/2026:12:34:56 +0000",
          method="GET", path="/api/test", status="200", size="1234", agent="curl/8.0"):
    common = f'{ip} - admin [{timestamp}] "{method} {path} HTTP/1.1" {status} {size}'
    return common if agent is None else common + f' "https://example.org/" "{agent}"'


def haproxy(*, ip="192.0.2.11", port="54321", timestamp="18/Oct/2026:12:34:56.123",
            method="POST", path="/login", status="403", size="567", tq="-1"):
    return (f'{ip}:{port} [{timestamp}] https-in app/server1 {tq}/0/1/12/13 '
            f'{status} {size} - - ---- 1/1/0/0/0 0/0 "{method} {path} HTTP/1.1"')


@override_settings(TIME_ZONE="UTC", ENABLE_GEO_LOOKUP=True)
class LogV2PreparationTests(SimpleTestCase):
    organization_uuid = UUID("b4593898-f1ac-4b02-b290-5a17fc44aa0d")
    delivery_uuid = UUID("123e4567-e89b-42d3-a456-426614174000")
    trusted_time = datetime(2026, 10, 18, 13, 0, 0, 123456, tzinfo=timezone.utc)
    routes = ((prepare_nginx_v2, nginx, "nginx"), (prepare_haproxy_v2, haproxy, "haproxy"))

    def prepare(self, function=prepare_nginx_v2, data=None, raw_body=None, **changes):
        if raw_body is None:
            raw_body = json.dumps({"log": nginx()} if data is None else data).encode()
        return function(**{
            "raw_body": raw_body, "organization_uuid": self.organization_uuid,
            "delivery_uuid": self.delivery_uuid, "trusted_time": self.trusted_time, **changes,
        })

    def assert_invalid(self, *, status=400, code="invalid_payload", **kwargs):
        with self.assertRaises(LogValidationError) as raised:
            self.prepare(**kwargs)
        self.assertEqual((raised.exception.http_status, raised.exception.code), (status, code))
        self.assertEqual(str(raised.exception), code)

    def rejection_codes(self, plan):
        return [(item.index, item.code) for item in plan.rejected]

    def test_nginx_combined_and_common_preserve_dedicated_mappings(self):
        raw = nginx()
        plan = self.prepare(data={"logs": [raw, nginx(agent=None), nginx(agent="-")]})
        self.assertEqual(len(plan.logs), 3)
        log = plan.logs[0]
        self.assertEqual((log.source_type, log.source_host, log.src_ip, log.src_port),
                         ("nginx", "unknown", "192.0.2.10", None))
        self.assertEqual((log.method, log.path, log.status_code, log.bytes_sent, log.user_agent),
                         ("GET", "/api/test", 200, 1234, "curl/8.0"))
        self.assertEqual((log.action, log.severity, log.raw_log), ("allow", "low", raw))
        self.assertEqual(log.metadata, {"remote_user": "admin", "request_full": "GET /api/test HTTP/1.1"})
        self.assertEqual([item.user_agent for item in plan.logs[1:]], ["", ""])
        self.assertEqual((log.dst_ip, log.dst_port, log.reason, log.geo_enriched), (None, None, "", False))
        self.assertEqual(log.timestamp, datetime(2026, 10, 18, 12, 34, 56, tzinfo=timezone.utc))

    def test_haproxy_preserves_dedicated_mappings_and_second_resolution(self):
        raw = haproxy()
        log = self.prepare(function=prepare_haproxy_v2, data={"log": raw, "server_name": "edge"}).logs[0]
        self.assertEqual((log.source_type, log.source_host, log.src_ip, log.src_port),
                         ("haproxy", "edge", "192.0.2.11", 54321))
        self.assertEqual((log.method, log.path, log.status_code, log.bytes_sent, log.user_agent),
                         ("POST", "/login", 403, 567, ""))
        self.assertEqual((log.action, log.severity, log.raw_log), ("deny", "medium", raw))
        self.assertEqual(log.metadata, {
            "frontend": "https-in", "backend": "app",
            "timings": {"tq": -1, "tw": 0, "tc": 1, "tr": 12, "tt": 13},
        })
        self.assertEqual(log.timestamp, datetime(2026, 10, 18, 12, 34, 56, tzinfo=timezone.utc))

    def test_action_and_severity_match_legacy_routes(self):
        for function, line, _ in self.routes:
            for status, expected in ((200, ("allow", "low")), (404, ("deny", "low")),
                                     (403, ("deny", "medium")), (429, ("rate_limit", "medium")),
                                     (500, ("deny", "high"))):
                with self.subTest(source=function.__name__, status=status):
                    log = self.prepare(function=function, data={"log": line(status=str(status))}).logs[0]
                    self.assertEqual((log.action, log.severity), expected)

    def test_single_and_ordered_batch_acknowledgments_are_exact(self):
        for function, line, route in self.routes:
            for selector, value, count in (("log", line(), 1), ("logs", [line(), line(path="/second")], 2)):
                with self.subTest(source=route, selector=selector):
                    plan = self.prepare(function=function, data={selector: value})
                    expected = (b'{"delivery_id":"123e4567-e89b-42d3-a456-426614174000",'
                                b'"result":"accepted","accepted_count":' + str(count).encode()
                                + b',"rejected":[]}')
                    self.assertEqual(plan.response_body, expected)
                    self.assertEqual(plan.http_status, 202)
                    self.assertEqual(len(plan.logs), count)
                    self.assertEqual(plan.rejected, ())
                    self.assert_receipt_compatible(plan, route, count)
                    if count == 2:
                        self.assertEqual(plan.logs[1].path, "/second")

    def assert_receipt_compatible(self, plan, route, accepted):
        receipt = PreparedDelivery(plan.http_status, plan.response_body, lambda **kwargs: accepted)
        self.assertEqual(_validate_plan(receipt, self.delivery_uuid, f"/api/v1/ingest/{route}/"), accepted)

    def test_mixed_batch_has_stable_indices_order_and_bounded_codes(self):
        for function, line, route in self.routes:
            plan = self.prepare(function=function, data={"logs": [line(), None, "private raw junk", line(path="/last")]})
            self.assertEqual([log.path for log in plan.logs], ["/api/test" if route == "nginx" else "/login", "/last"])
            self.assertEqual(self.rejection_codes(plan), [(1, "invalid_member"), (2, "parse_error")])
            self.assertEqual(plan.response_body,
                             b'{"delivery_id":"123e4567-e89b-42d3-a456-426614174000",'
                             b'"result":"partial","accepted_count":2,"rejected":['
                             b'{"index":1,"code":"invalid_member"},{"index":2,"code":"parse_error"}]}')
            self.assert_receipt_compatible(plan, route, 2)

    def test_fully_rejected_batches_are_terminal_202_including_bad_single_members(self):
        for function, _, route in self.routes:
            for member in (None, True, 1, {}, [], "", " \t\n", "private raw junk"):
                with self.subTest(source=route, member=member):
                    plan = self.prepare(function=function, data={"log": member})
                    code = "parse_error" if member == "private raw junk" else "invalid_member"
                    self.assertEqual(plan.logs, ())
                    self.assertEqual(self.rejection_codes(plan), [(0, code)])
                    self.assertEqual(json.loads(plan.response_body)["result"], "rejected")
                    self.assertEqual(plan.http_status, 202)
                    self.assert_receipt_compatible(plan, route, 0)

    def test_structural_errors_are_whole_request_errors_for_both_routes(self):
        for function, _, route in self.routes:
            for data in (None, [], "text", 1, True, {}, {"log": nginx(), "logs": []},
                         {"logs": []}, {"logs": "text"}, {"logs": {}}, {"logs": None}, {"logs": True}):
                with self.subTest(source=route, data=data):
                    self.assert_invalid(function=function, raw_body=json.dumps(data).encode())
            self.assert_invalid(function=function, data={"logs": [None] * 1001}, status=413, code="payload_too_large")

    def test_shared_server_name_rules_and_trusted_ownership(self):
        for function, line, _ in self.routes:
            for name in ("edge", "å" * 255, " host "):
                plan = self.prepare(function=function, data={
                    "log": line(), "server_name": name, "organization_uuid": "spoofed",
                    "organization_id": "spoofed", "delivery_id": "spoofed", "source_type": "crowdsec",
                })
                self.assertEqual(plan.server_name, name)
                self.assertEqual(plan.logs[0].source_host, name)
                self.assertEqual(plan.logs[0].organization_id, self.organization_uuid)
                self.assertIn(str(self.delivery_uuid).encode(), plan.response_body)
            for name in (None, "", "x" * 256, True, 1, [], {}):
                self.assert_invalid(function=function, data={"log": "bad", "server_name": name})

    def test_invalid_explicit_timestamps_never_fall_back(self):
        for function, line, route in self.routes:
            times = ["", "bad", "31/Feb/2026:12:34:56", "18/Oct/2026:25:34:56",
                     "18/Oct/2026:12:34:56 +2400", "18/Oct/2026:12:34:56 +1260",
                     "01/Jan/0001:00:00:00 +0100", "31/Dec/9999:23:59:59 -0100"]
            if route == "haproxy":
                times += ["18/Oct/2026:12:34:56.", "18/Oct/2026:12:34:56.bad",
                          "18/Oct/2026:12:34:56.1234567", "18/Oct/2026:12:34:56.123.extra"]
            for timestamp in times:
                with self.subTest(source=route, timestamp=timestamp):
                    plan = self.prepare(function=function, data={"log": line(timestamp=timestamp)})
                    self.assertEqual(self.rejection_codes(plan), [(0, "invalid_timestamp")])

    def test_offsets_are_honored_and_normalized_to_utc(self):
        for function, line, route in self.routes:
            fraction = ".123456" if route == "haproxy" else ""
            for offset, hour, minute in (("+0530", 7, 4), ("-0200", 14, 34), ("+0000", 12, 34)):
                log = self.prepare(function=function, data={"log": line(
                    timestamp="18/Oct/2026:12:34:56" + fraction + " " + offset,
                )}).logs[0]
                self.assertEqual(log.timestamp, datetime(2026, 10, 18, hour, minute, 56, tzinfo=timezone.utc))
                self.assertIs(log.timestamp.tzinfo, timezone.utc)

    @override_settings(TIME_ZONE="Europe/Stockholm")
    def test_offset_free_times_use_configured_zone_and_reject_dst_gaps_and_folds(self):
        for function, line, route in self.routes:
            for timestamp in ("29/Mar/2026:02:30:00", "25/Oct/2026:02:30:00"):
                self.assertEqual(self.rejection_codes(self.prepare(
                    function=function, data={"log": line(timestamp=timestamp)},
                )), [(0, "invalid_timestamp")])
            log = self.prepare(function=function, data={"log": line(timestamp="18/Oct/2026:12:34:56")}).logs[0]
            self.assertEqual(log.timestamp, datetime(2026, 10, 18, 10, 34, 56, tzinfo=timezone.utc))
            # An explicit offset disambiguates the fall-back hour.
            log = self.prepare(function=function, data={"log": line(timestamp="25/Oct/2026:02:30:00 +0200")}).logs[0]
            self.assertEqual(log.timestamp, datetime(2026, 10, 25, 0, 30, tzinfo=timezone.utc))

    def test_timestamp_fractions_and_utc_defaults_where_permitted(self):
        for fraction in ("", ".1", ".123", ".123456"):
            log = self.prepare(function=prepare_haproxy_v2, data={"log": haproxy(
                timestamp="18/Oct/2026:12:34:56" + fraction,
            )}).logs[0]
            self.assertEqual(log.timestamp, datetime(2026, 10, 18, 12, 34, 56, tzinfo=timezone.utc))
        for function, line, _ in self.routes:
            log = self.prepare(function=function, data={"log": line()}).logs[0]
            self.assertEqual((log.created_at, log.updated_at), (self.trusted_time, self.trusted_time))
            self.assertNotEqual(log.timestamp, self.trusted_time)

    def test_field_lengths_use_character_counts_and_real_model_limits(self):
        for function, line, route in self.routes:
            for field in ("method", "path", *(("user_agent",) if route == "nginx" else ())):
                key = "agent" if field == "user_agent" else field
                limit = SecurityLog._meta.get_field(field).max_length
                valid = self.prepare(function=function, data={"log": line(**{key: "å" * limit})})
                self.assertEqual(getattr(valid.logs[0], field), "å" * limit)
                invalid = self.prepare(function=function, data={"log": line(**{key: "å" * (limit + 1)})})
                self.assertEqual(self.rejection_codes(invalid), [(0, "field_too_long")])

    def test_invalid_ips_ports_and_integer_ranges(self):
        for function, line, route in self.routes:
            bad = [{"ip": ip} for ip in ("999.1.2.3", "host.example", "192.0.2.1/24", "fe80::1%eth0")]
            bad += [{"status": str(value)} for value in (-1, 2**31)]
            bad += [{"size": str(value)} for value in (-1, 2**63)]
            if route == "haproxy":
                bad += [{"port": str(value)} for value in (-1, 65536, 2**31)]
            for changes in bad:
                with self.subTest(source=route, changes=changes):
                    plan = self.prepare(function=function, data={"log": line(**changes)})
                    self.assertEqual(self.rejection_codes(plan), [(0, "invalid_field")])
            for changes in ({"status": "0", "size": "0"}, {"status": str(2**31 - 1), "size": str(2**63 - 1)}):
                self.assertEqual(len(self.prepare(function=function, data={"log": line(**changes)}).logs), 1)
            if route == "haproxy":
                for port in ("0", "65535"):
                    self.assertEqual(self.prepare(function=function, data={"log": line(port=port)}).logs[0].src_port, int(port))

    def test_member_errors_follow_approved_precedence(self):
        for function, line, _ in self.routes:
            members = [None, "junk " + "x" * 3000,
                       line(timestamp="bad", path="x" * 2049, ip="999.1.1.1"),
                       line(path="x" * 2049, ip="999.1.1.1"), line(ip="999.1.1.1")]
            plan = self.prepare(function=function, data={"logs": members})
            self.assertEqual(self.rejection_codes(plan), list(enumerate([
                "invalid_member", "parse_error", "invalid_timestamp", "field_too_long", "invalid_field",
            ])))

    def test_parse_failure_and_trailing_garbage_are_bounded(self):
        for function, line, _ in self.routes:
            for member in ("secret parser text", line() + " garbage"):
                plan = self.prepare(function=function, data={"log": member})
                self.assertEqual(self.rejection_codes(plan), [(0, "parse_error")])
                self.assertNotIn(b"secret", plan.response_body)

    def test_legacy_raw_line_whitespace_mappings_are_preserved(self):
        for function, line, route in self.routes:
            raw = "  " + line() + "\n"
            log = self.prepare(function=function, data={"log": raw}).logs[0]
            self.assertEqual(log.raw_log, raw.strip() if route == "nginx" else raw)

    def test_haproxy_malformed_tokens_do_not_cause_quadratic_backtracking(self):
        prefix = '192.0.2.1:123 [18/Oct/2026:12:34:56] front '
        members = [prefix + "/" * 32768,
                   prefix + 'app/server 0/0/0/0/0 200 123' + " " * 65536 + "x"]
        for member in members:
            with self.subTest(length=len(member)):
                started = perf_counter()
                plan = self.prepare(function=prepare_haproxy_v2, data={"log": member})
                elapsed = perf_counter() - started
                self.assertEqual(self.rejection_codes(plan), [(0, "parse_error")])
                # A generous budget distinguishes linear matching from multi-second backtracking.
                self.assertLess(elapsed, 2)

    def test_haproxy_backend_split_preserves_last_slash_mapping(self):
        raw = haproxy().replace("app/server1", "app/cluster/server1")
        log = self.prepare(function=prepare_haproxy_v2, data={"log": raw}).logs[0]
        self.assertEqual(log.metadata["backend"], "app/cluster")
        for token in ("app/", "/server", "server"):
            plan = self.prepare(function=prepare_haproxy_v2, data={
                "log": haproxy().replace("app/server1", token),
            })
            self.assertEqual(self.rejection_codes(plan), [(0, "parse_error")])

    def test_strict_json_failures_including_unknown_fields(self):
        bodies = [b"", b" ", b"{", b'{"log":}', b'{"log":"x"} trailing',
                  b'{"log":"\xff"}', b'{"log":"\xc0\xaf"}', b'\xff\xfe{\x00}\x00',
                  b'{"log":"a","log":"b"}', b'{"log":"x","extra":{"a":1,"\\u0061":2}}']
        for token in (b"NaN", b"Infinity", b"-Infinity", b"1e309", b"-1e999999"):
            bodies.append(b'{"log":"x","extra":[' + token + b']}')
        for key, value in (("text", "\x00"), ("\x00", "value"), ("text", "\ud800"),
                           ("text", "\udfff"), ("\ud800", "value")):
            bodies.append(json.dumps({"log": nginx(), "unused": [{key: value}]}).encode())
        for function, _, route in self.routes:
            for body in bodies:
                with self.subTest(source=route, body=body):
                    self.assert_invalid(function=function, raw_body=body)

    def test_approved_decoder_limits_and_valid_unknown_json(self):
        depth = 10000
        for function, line, _ in self.routes:
            self.assert_invalid(function=function, raw_body=b'{"log":"x","extra":' + b'[' * depth + b'0' + b']' * depth + b'}')
            limit = sys.get_int_max_str_digits()
            if limit:
                self.assert_invalid(function=function, raw_body=b'{"log":"x","extra":' + b'9' * (limit + 1) + b'}')
            self.assertEqual(len(self.prepare(function=function, data={
                "log": line(), "extra": {"text": "å ☃ 😀", "large": 10**400, "float": 1e308},
            }).logs), 1)

    def test_raw_body_limit_is_inclusive(self):
        for function, line, _ in self.routes:
            body = json.dumps({"log": line()}).encode()
            maximum = body + b" " * (1048576 - len(body))
            self.assertEqual(len(self.prepare(function=function, raw_body=maximum).logs), 1)
            self.assert_invalid(function=function, raw_body=maximum + b" ", status=413, code="payload_too_large")

    def test_maximum_member_count_and_response_size_without_truncation(self):
        for function, line, route in self.routes:
            plan = self.prepare(function=function, data={"logs": [line()] * 1000})
            self.assertEqual(len(plan.logs), 1000)
            self.assertEqual(len({log.id for log in plan.logs}), 1000)
            self.assert_receipt_compatible(plan, route, 1000)
            # invalid_timestamp is the longest approved rejection code.
            plan = self.prepare(function=function, data={"logs": [line(timestamp="bad")] * 1000})
            self.assertEqual(plan.logs, ())
            self.assertEqual(self.rejection_codes(plan), [(i, "invalid_timestamp") for i in range(1000)])
            self.assertLessEqual(len(plan.response_body), 65536)
            self.assert_receipt_compatible(plan, route, 0)

    def test_results_are_immutable_unsaved_and_have_finalized_defaults(self):
        for function, line, _ in self.routes:
            plan = self.prepare(function=function, data={"logs": [line(), None]})
            self.assertIsInstance(plan.logs, tuple)
            self.assertIsInstance(plan.rejected, tuple)
            with self.assertRaises(FrozenInstanceError):
                plan.response_body = b"changed"
            with self.assertRaises(FrozenInstanceError):
                plan.rejected[0].code = "changed"
            log = plan.logs[0]
            self.assertTrue(log._state.adding)
            self.assertIsNone(log._state.db)
            self.assertIsInstance(log.id, UUID)
            self.assertEqual((log.created_at, log.updated_at), (self.trusted_time, self.trusted_time))
            self.assertIsNone(log.deleted_at)
            self.assertFalse(hasattr(plan, "persist"))

    def test_invalid_trusted_context_is_a_caller_error(self):
        for function, _, _ in self.routes:
            for changes in (
                {"organization_uuid": str(self.organization_uuid)}, {"organization_uuid": None},
                {"delivery_uuid": str(self.delivery_uuid)}, {"delivery_uuid": UUID(int=0)},
                {"trusted_time": None}, {"trusted_time": 1792238400},
                {"trusted_time": self.trusted_time.replace(tzinfo=None)},
                {"trusted_time": datetime(1, 1, 1, tzinfo=timezone(timedelta(hours=1)))},
                {"raw_body": "not bytes"},
            ):
                with self.subTest(source=function.__name__, changes=changes):
                    with self.assertRaisesMessage(ValueError, "Invalid log preparation input") as raised:
                        self.prepare(function=function, **changes)
                    self.assertNotIsInstance(raised.exception, LogValidationError)
            with self.assertRaises(TypeError):
                function(raw_body=b'{}', organization_uuid=self.organization_uuid, delivery_uuid=self.delivery_uuid)

    def test_deterministic_acknowledgments_and_normalized_trusted_defaults(self):
        for function, line, _ in self.routes:
            data = {"logs": [line(), "bad", None]}
            first = self.prepare(function=function, data=data)
            second = self.prepare(function=function, data=data, trusted_time=self.trusted_time.astimezone(
                timezone(timedelta(hours=5, minutes=30)),
            ))
            self.assertEqual(first.response_body, second.response_body)
            self.assertEqual(second.logs[0].created_at, self.trusted_time)
            self.assertIs(second.logs[0].created_at.tzinfo, timezone.utc)

    def test_preparation_has_no_database_or_external_effects(self):
        with (
            patch.object(SecurityLog, "save", side_effect=AssertionError("Saved log")),
            patch("django.db.transaction.atomic", side_effect=AssertionError("Opened transaction")),
            patch("django.db.transaction.on_commit", side_effect=AssertionError("Registered hook")),
            patch("socket.socket", side_effect=AssertionError("Opened socket")),
            patch("apps.logs.tasks.enrich_log_with_geoip.delay", side_effect=AssertionError("Published task")),
            patch("apps.logs.tasks.enqueue_geoip_enrichment", side_effect=AssertionError("Enrichment")),
            patch("apps.logs.services.server_discovery.ServerDiscoveryService.discover_or_update_server",
                  side_effect=AssertionError("Discovery")),
            patch("django.utils.timezone.now", side_effect=AssertionError("Worker clock")),
            patch("apps.ingest.parsers.nginx.NginxParser.parse", side_effect=AssertionError("Legacy parser")),
            patch("apps.ingest.parsers.haproxy.HAProxyParser.parse", side_effect=AssertionError("Legacy parser")),
        ):
            for function, line, route in self.routes:
                for data in ({"log": line()}, {"logs": [line(), "bad", None]}, {"log": "bad"}):
                    plan = self.prepare(function=function, data=data)
                    self.assert_receipt_compatible(plan, route, len(plan.logs))

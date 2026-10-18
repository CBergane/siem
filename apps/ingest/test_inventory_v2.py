"""Pure inventory plans; no HTTP activation or production persistence hooks."""
import json
import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from uuid import UUID

from django.test import SimpleTestCase, override_settings

from apps.ingest.inventory_v2 import (
    InventoryValidationError, prepare_inventory_v2, prepare_service_inventory_v2,
)
from apps.ingest.receipt_service import PreparedDelivery, _validate_plan
from apps.logs.models import InventorySnapshot, ServiceSnapshot


@override_settings(TIME_ZONE="Pacific/Honolulu", ENABLE_GEO_LOOKUP=True)
class InventoryV2PreparationTests(SimpleTestCase):
    organization_uuid = UUID("b4593898-f1ac-4b02-b290-5a17fc44aa0d")
    delivery_uuid = UUID("123e4567-e89b-42d3-a456-426614174000")
    trusted_time = datetime(2026, 10, 18, 12, 34, 56, 123456, tzinfo=timezone.utc)
    acknowledgment = (
        b'{"delivery_id":"123e4567-e89b-42d3-a456-426614174000",'
        b'"result":"accepted","accepted_count":1,"rejected":[]}'
    )

    def prepare(self, function=prepare_inventory_v2, data=None, raw_body=None, **changes):
        if raw_body is None:
            raw_body = json.dumps({"payload": {"os": "Linux"}} if data is None else data).encode()
        return function(**{
            "raw_body": raw_body, "organization_uuid": self.organization_uuid,
            "delivery_uuid": self.delivery_uuid, "trusted_time": self.trusted_time, **changes,
        })

    def assert_invalid(self, *, status=400, code="invalid_payload", **kwargs):
        with self.assertRaises(InventoryValidationError) as raised:
            self.prepare(**kwargs)
        self.assertEqual(raised.exception.http_status, status)
        self.assertEqual(raised.exception.code, code)
        self.assertEqual(str(raised.exception), code)

    def test_system_snapshot_preserves_payload_and_trusted_ownership(self):
        data = {
            "server_name": "host-01", "timestamp": 0,
            "organization_uuid": "untrusted", "delivery_id": "untrusted",
            "payload": {"os": "Linux", "ports": [22, 443], "nested": {"enabled": True}},
        }
        plan = self.prepare(data=data)
        self.assertIsInstance(plan.snapshot, InventorySnapshot)
        self.assertEqual(plan.snapshot.organization_id, self.organization_uuid)
        self.assertEqual(plan.snapshot.source_host, "host-01")
        self.assertEqual(plan.snapshot.timestamp, datetime(1970, 1, 1, tzinfo=timezone.utc))
        self.assertEqual(plan.snapshot.payload, data["payload"])

    def test_service_snapshot_preserves_entries(self):
        services = [
            {"name": "ssh.service", "state": "active", "enabled": True},
            {"name": "example.service", "extra": {"status": None}},
        ]
        plan = self.prepare(
            function=prepare_service_inventory_v2,
            data={"server_name": "host-02", "captured_at": 1792238400, "services": services},
        )
        self.assertIsInstance(plan.snapshot, ServiceSnapshot)
        self.assertEqual(plan.snapshot.organization_id, self.organization_uuid)
        self.assertEqual(plan.snapshot.source_host, "host-02")
        self.assertEqual(plan.snapshot.captured_at, datetime(2026, 10, 17, 12, tzinfo=timezone.utc))
        self.assertEqual(plan.snapshot.services, services)

    def test_acknowledgment_is_exact_and_compatible_with_receipt_validation(self):
        for function, data, route in (
            (prepare_inventory_v2, {"payload": {"os": "Linux"}}, "inventory/"),
            (prepare_service_inventory_v2, {"services": [{"name": "ssh"}]}, "inventory/services/"),
        ):
            with self.subTest(route=route):
                plan = self.prepare(function=function, data=data)
                self.assertEqual(plan.http_status, 202)
                self.assertEqual(plan.response_body, self.acknowledgment)
                receipt_plan = PreparedDelivery(plan.http_status, plan.response_body, lambda **kwargs: 1)
                self.assertEqual(_validate_plan(
                    receipt_plan, self.delivery_uuid, "/api/v1/ingest/" + route,
                ), 1)
                self.assertTrue(plan.snapshot._state.adding)
                self.assertIsNone(plan.snapshot._state.db)
                self.assertIsInstance(plan.snapshot.id, UUID)
                self.assertIsNone(plan.snapshot.created_at)
                self.assertIsNone(plan.snapshot.updated_at)

    def test_acknowledgment_uses_supplied_delivery_uuid(self):
        delivery = UUID("2d9cc652-3af3-4441-9b89-b0ca939b2baf")
        self.assertEqual(self.prepare(delivery_uuid=delivery).response_body,
                         self.acknowledgment.replace(str(self.delivery_uuid).encode(), str(delivery).encode()))

    def test_each_snapshot_is_one_member_even_with_large_internal_lists(self):
        services = [{"name": "ssh.service"}] * 1001
        for function, data in (
            (prepare_service_inventory_v2, {"services": services}),
            (prepare_inventory_v2, {"payload": {"ports": list(range(1001))}}),
        ):
            with self.subTest(function=function.__name__):
                self.assertEqual(self.prepare(function=function, data=data).response_body, self.acknowledgment)

    def test_wrong_root_types_are_rejected_for_both_routes(self):
        for function in (prepare_inventory_v2, prepare_service_inventory_v2):
            for data in ([], [1], "inventory", 1, 1.5, True, None):
                with self.subTest(function=function.__name__, data=data):
                    self.assert_invalid(function=function, raw_body=json.dumps(data).encode())

    def test_inventory_requires_a_nonempty_object_payload(self):
        for data in ({}, {"services": [{"name": "ssh"}]},
                     *({"payload": value} for value in (None, {}, [], [1], "Linux", 1, True))):
            with self.subTest(data=data):
                self.assert_invalid(data=data)

    def test_services_require_a_nonempty_list_of_valid_entries(self):
        invalid = [None, [], {}, "ssh", 1, True]
        for value in invalid:
            with self.subTest(services=value):
                self.assert_invalid(function=prepare_service_inventory_v2, data={"services": value})
        self.assert_invalid(function=prepare_service_inventory_v2, data={})
        for entry in (None, [], "ssh", 1, True, {}, {"name": ""}, {"name": None},
                      {"name": 1}, {"name": True}, {"name": "ssh", "state": None},
                      {"name": "ssh", "state": False}, {"name": "ssh", "enabled": 1},
                      {"name": "ssh", "enabled": "true"}, {"name": "ssh", "enabled": None}):
            with self.subTest(entry=entry):
                self.assert_invalid(function=prepare_service_inventory_v2,
                                    data={"services": [{"name": "valid"}, entry]})

    def test_server_name_is_optional_bounded_and_never_coerced(self):
        for function, data in (
            (prepare_inventory_v2, {"payload": {"ok": True}}),
            (prepare_service_inventory_v2, {"services": [{"name": "ssh"}]}),
        ):
            self.assertEqual(self.prepare(function=function, data=data).snapshot.source_host, "unknown")
            for hostname in ("host", "å" * 255, " host "):
                with self.subTest(hostname=hostname):
                    plan = self.prepare(function=function, data={**data, "server_name": hostname})
                    self.assertEqual(plan.snapshot.source_host, hostname)
            for hostname in (None, "", "x" * 256, 1, False, [], {}):
                with self.subTest(hostname=hostname):
                    self.assert_invalid(function=function, data={**data, "server_name": hostname})

    def test_timestamp_boundaries_are_utc_for_both_routes(self):
        for function, field, time_field, data in (
            (prepare_inventory_v2, "timestamp", "timestamp", {"payload": {"ok": True}}),
            (prepare_service_inventory_v2, "captured_at", "captured_at", {"services": [{"name": "ssh"}]}),
        ):
            for seconds, expected in (
                (0, datetime(1970, 1, 1, tzinfo=timezone.utc)),
                (253402300799, datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone.utc)),
            ):
                with self.subTest(function=function.__name__, seconds=seconds):
                    snapshot = self.prepare(function=function, data={**data, field: seconds}).snapshot
                    actual = getattr(snapshot, time_field)
                    self.assertEqual(actual, expected)
                    self.assertIs(actual.tzinfo, timezone.utc)

    def test_explicit_invalid_timestamps_never_use_the_default(self):
        for function, field, data in (
            (prepare_inventory_v2, "timestamp", {"payload": {"ok": True}}),
            (prepare_inventory_v2, "captured_at", {"payload": {"ok": True}}),
            (prepare_service_inventory_v2, "captured_at", {"services": [{"name": "ssh"}]}),
        ):
            for value in (None, True, False, 0.0, 1.5, "0", "1792238400", -1,
                          253402300800, 2**63 - 1, [], {}):
                with self.subTest(function=function.__name__, field=field, value=value):
                    self.assert_invalid(function=function, data={**data, field: value})

    def test_inventory_timestamp_presence_takes_precedence_over_alias(self):
        plan = self.prepare(data={"payload": {"ok": True}, "timestamp": 0, "captured_at": "ignored"})
        self.assertEqual(plan.snapshot.timestamp, datetime(1970, 1, 1, tzinfo=timezone.utc))
        self.assert_invalid(data={"payload": {"ok": True}, "timestamp": None, "captured_at": 0})
        alias = self.prepare(data={"payload": {"ok": True}, "captured_at": 0})
        self.assertEqual(alias.snapshot.timestamp, datetime(1970, 1, 1, tzinfo=timezone.utc))

    def test_missing_timestamps_use_only_supplied_trusted_time(self):
        supplied = self.trusted_time.astimezone(timezone(timedelta(hours=5, minutes=30)))
        with patch("django.utils.timezone.now", side_effect=AssertionError("Worker clock used")):
            for function, field, data in (
                (prepare_inventory_v2, "timestamp", {"payload": {"ok": True}}),
                (prepare_service_inventory_v2, "captured_at", {"services": [{"name": "ssh"}]}),
            ):
                snapshot = self.prepare(function=function, data=data, trusted_time=supplied).snapshot
                self.assertEqual(getattr(snapshot, field), self.trusted_time)
                self.assertIs(getattr(snapshot, field).tzinfo, timezone.utc)

    def test_invalid_trusted_context_is_a_caller_error(self):
        for changes in (
            {"organization_uuid": str(self.organization_uuid)}, {"organization_uuid": None},
            {"delivery_uuid": str(self.delivery_uuid)}, {"delivery_uuid": UUID(int=0)},
            {"trusted_time": None}, {"trusted_time": 1792238400},
            {"trusted_time": self.trusted_time.replace(tzinfo=None)},
            {"trusted_time": datetime(1, 1, 1, tzinfo=timezone(timedelta(hours=1)))},
            {"raw_body": "not raw bytes"},
        ):
            for function in (prepare_inventory_v2, prepare_service_inventory_v2):
                with self.subTest(function=function.__name__, fields=list(changes)):
                    with self.assertRaisesMessage(ValueError, "Invalid inventory preparation input") as raised:
                        self.prepare(function=function, **changes)
                    self.assertNotIsInstance(raised.exception, InventoryValidationError)

    def test_trusted_time_is_required_even_when_payload_has_a_timestamp(self):
        for function in (prepare_inventory_v2, prepare_service_inventory_v2):
            with self.subTest(function=function.__name__):
                with self.assertRaises(TypeError):
                    function(raw_body=b'{"timestamp":0,"captured_at":0}',
                             organization_uuid=self.organization_uuid, delivery_uuid=self.delivery_uuid)

    def test_duplicate_keys_are_rejected_at_every_object_depth(self):
        for body in (
            b'{"payload":{"ok":1},"payload":{"ok":2}}',
            b'{"payload":{"same":1,"same":2}}',
            b'{"payload":{"nested":[{"a":1,"\\u0061":2}]}}',
            b'{"services":[{"name":"ssh","name":"http"}]}',
        ):
            with self.subTest(body=body):
                self.assert_invalid(raw_body=body, function=(
                    prepare_service_inventory_v2 if b'"services"' in body else prepare_inventory_v2
                ))

    def test_malformed_json_and_utf8_are_bounded_payload_errors(self):
        for body in (b"", b" ", b"{", b'{"payload":}', b'{"payload":{}} trailing',
                     b'{"payload":{"text":"\xff"}}', b'{"payload":{"text":"\xc0\xaf"}}',
                     b'\xff\xfe{\x00}\x00'):
            with self.subTest(body=body):
                self.assert_invalid(raw_body=body)

    def test_nonfinite_numbers_and_exponent_overflow_are_rejected(self):
        for token in (b"NaN", b"Infinity", b"-Infinity", b"1e309", b"-1e999999"):
            with self.subTest(token=token):
                self.assert_invalid(raw_body=b'{"payload":{"nested":[' + token + b']}}')
                self.assert_invalid(function=prepare_service_inventory_v2,
                                    raw_body=b'{"services":[{"name":"ssh","extra":' + token + b'}]}')

    def test_invalid_unicode_and_nul_are_rejected_even_in_unknown_fields(self):
        for key, value in (("text", "\x00"), ("\x00", "value"), ("text", "\ud800"),
                           ("text", "\udfff"), ("\ud800", "value")):
            with self.subTest(key=repr(key), value=repr(value)):
                self.assert_invalid(data={"payload": {"ok": True}, "unused": [{key: value}]})
        self.assert_invalid(raw_body=b'{"payload":{"text":"unescaped\x00nul"}}')

    def test_valid_unicode_and_finite_numbers_are_preserved(self):
        payload = {"text": "å ☃ 😀 NaN Infinity", "large": 10**400,
                   "float": 1e308, "small": 5e-324, "nested": [True, False, None]}
        self.assertEqual(self.prepare(data={"payload": payload}).snapshot.payload, payload)

    def test_decoder_nesting_and_integer_limits_are_bounded(self):
        # Python 3.12's C JSON decoder does not share the Python frame limit.
        depth = 10000
        self.assert_invalid(raw_body=b'{"payload":{"nested":' + b"[" * depth + b"0"
                            + b"]" * depth + b"}}")
        limit = sys.get_int_max_str_digits()
        if limit:
            self.assert_invalid(raw_body=b'{"payload":{"number":' + b"9" * (limit + 1) + b"}}")
        self.assertEqual(self.prepare(data={"payload": {"nested": [[[1]]]}}).snapshot.payload,
                         {"nested": [[[1]]]})

    def test_request_size_boundary_includes_trailing_json_whitespace(self):
        body = b'{"payload":{"ok":true}}'
        maximum = body + b" " * (1048576 - len(body))
        self.assertEqual(self.prepare(raw_body=maximum).response_body, self.acknowledgment)
        self.assert_invalid(raw_body=maximum + b" ", status=413, code="payload_too_large")

    def test_preparation_has_no_queries_writes_transactions_or_publication(self):
        # SimpleTestCase also rejects database access on every unapproved alias.
        with (
            patch.object(ServiceSnapshot, "save", side_effect=AssertionError("Saved services")),
            patch.object(InventorySnapshot, "save", side_effect=AssertionError("Saved inventory")),
            patch("django.db.transaction.atomic", side_effect=AssertionError("Opened transaction")),
            patch("django.db.transaction.on_commit", side_effect=AssertionError("Registered hook")),
            patch("socket.socket", side_effect=AssertionError("Opened socket")),
            patch("apps.logs.tasks.enrich_log_with_geoip.delay", side_effect=AssertionError("Published task")),
            patch("django.utils.timezone.now", side_effect=AssertionError("Used worker clock")),
        ):
            system = self.prepare()
            services = self.prepare(function=prepare_service_inventory_v2,
                                    data={"services": [{"name": "ssh"}]})
            self.assertEqual(system.snapshot.timestamp, self.trusted_time)
            self.assertEqual(services.snapshot.captured_at, self.trusted_time)
            self.assertTrue(system.snapshot._state.adding)
            self.assertTrue(services.snapshot._state.adding)

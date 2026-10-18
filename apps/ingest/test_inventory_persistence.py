"""Real inventory outputs under the PostgreSQL receipt transaction contract."""
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
from datetime import datetime, timedelta, timezone
from threading import Barrier
from unittest import skipUnless
from unittest.mock import Mock, patch
from uuid import UUID, uuid4

from django.db import connection, connections, IntegrityError, OperationalError, transaction
from django.db.models.signals import post_save, pre_save
from django.test import TransactionTestCase, override_settings

from apps.ingest.inventory_persistence import prepare_inventory_delivery
from apps.ingest.inventory_v2 import prepare_inventory_v2, prepare_service_inventory_v2
from apps.ingest.receipt_service import PreparedDelivery, ReceiptOutcome, ReceiptResult, deliver
from apps.logs.models import InventorySnapshot, ServiceSnapshot
from apps.organizations.models import Organization


class _InventoryPersistenceContract:
    delivery_uuid = UUID("123e4567-e89b-42d3-a456-426614174000")
    trusted_time = datetime(2026, 10, 18, 12, 34, 56, 123456, tzinfo=timezone.utc)
    acknowledgment = (
        b'{"delivery_id":"123e4567-e89b-42d3-a456-426614174000",'
        b'"result":"accepted","accepted_count":1,"rejected":[]}'
    )

    def setUp(self):
        super().setUp()
        self.db = connections["default"]
        self.organization = Organization.objects.create(name="Inventory A", slug="inventory-a")
        self.other_org = Organization.objects.create(name="Inventory B", slug="inventory-b")
        self.agent_uuid = uuid4()
        self.raw_body = json.dumps(self.data).encode()

    def candidate(self, *, organization_uuid=None, raw_body=None, trusted_time=None):
        return self.preparer(
            raw_body=self.raw_body if raw_body is None else raw_body,
            organization_uuid=self.organization.id if organization_uuid is None else organization_uuid,
            delivery_uuid=self.delivery_uuid,
            trusted_time=self.trusted_time if trusted_time is None else trusted_time,
        )

    def prepare(self):
        return prepare_inventory_delivery(self.candidate())

    def deliver(self, **changes):
        return deliver(**{
            "organization_uuid": self.organization.id, "agent_uuid": self.agent_uuid,
            "delivery_uuid": self.delivery_uuid, "method": "POST",
            "canonical_path": self.path, "raw_body": self.raw_body,
            "prepare": self.prepare, **changes,
        })

    @contextmanager
    def observer(self):
        db = self.db.copy()
        try:
            yield db
        finally:
            db.close()

    def committed(self):
        # New physical connections see only committed rows, even during a write.
        with self.observer() as db, db.cursor() as cursor:
            cursor.execute("""
                SELECT organization_uuid, agent_uuid, delivery_uuid, method,
                       canonical_path, body_sha256, http_status, response_body
                FROM ingest_ingestreceipt ORDER BY organization_uuid, agent_uuid
            """)
            receipts = [(*row[:5], bytes(row[5]), row[6], bytes(row[7]))
                        for row in cursor.fetchall()]
            outputs = {}
            for model, content, captured in (
                (InventorySnapshot, "payload", "timestamp"),
                (ServiceSnapshot, "services", "captured_at"),
            ):
                cursor.execute(
                    f'SELECT id, organization_id, source_host, "{content}"::text, "{captured}" '
                    f'FROM {db.ops.quote_name(model._meta.db_table)} ORDER BY organization_id, id'
                )
                outputs[model] = [(*row[:3], json.loads(row[3]), row[4]) for row in cursor.fetchall()]
            cursor.execute("SELECT count(*) FROM logs_securitylog")
            self.assertEqual(cursor.fetchone(), (0,))
            cursor.execute("SELECT count(*) FROM logs_serveralias")
            self.assertEqual(cursor.fetchone(), (0,))
            return receipts, outputs

    def assert_empty(self):
        self.assertEqual(self.committed(), ([], {InventorySnapshot: [], ServiceSnapshot: []}))

    def assert_single_output(self, *, snapshot_id=None, content=None, captured=None, host="host-å"):
        receipts, outputs = self.committed()
        self.assertEqual(receipts, [(
            self.organization.id, self.agent_uuid, self.delivery_uuid, "POST", self.path,
            hashlib.sha256(self.raw_body).digest(), 202, self.acknowledgment,
        )])
        self.assertEqual(len(outputs[self.model]), 1)
        row = outputs[self.model][0]
        self.assertIsInstance(row[0], UUID)
        if snapshot_id is not None:
            self.assertEqual(row[0], snapshot_id)
        self.assertEqual(row[1:], (
            self.organization.id, host,
            self.data[self.content_field] if content is None else content,
            self.trusted_time if captured is None else captured,
        ))
        other = ServiceSnapshot if self.model is InventorySnapshot else InventorySnapshot
        self.assertEqual(outputs[other], [])

    def test_first_delivery_commits_real_snapshot_and_receipt_atomically(self):
        candidate = self.candidate()
        commit = self.db.commit

        def observe_commit():
            self.assert_empty()
            commit()
            self.assert_single_output(snapshot_id=candidate.snapshot.id)

        with patch.object(self.db, "commit", side_effect=observe_commit) as commits:
            result = self.deliver(prepare=lambda: prepare_inventory_delivery(candidate))
        self.assertEqual(result, ReceiptResult(ReceiptOutcome.COMMITTED, 202, self.acknowledgment))
        self.assertEqual(commits.call_count, 1)
        self.assert_single_output(snapshot_id=candidate.snapshot.id)

    def test_preparation_and_binding_are_pure_and_keep_exact_bytes(self):
        with self.assertNumQueries(0), patch(
            "django.utils.timezone.now", side_effect=AssertionError("Worker clock during preparation"),
        ), patch.object(self.model, "save", side_effect=AssertionError("Preparation wrote")):
            candidate = self.candidate()
            plan = prepare_inventory_delivery(candidate)
        self.assertIsInstance(plan, PreparedDelivery)
        self.assertEqual(plan.http_status, 202)
        self.assertIs(plan.response_body, candidate.response_body)
        self.assertEqual(plan.response_body, self.acknowledgment)
        self.assertTrue(candidate.snapshot._state.adding)
        self.assertIsNone(candidate.snapshot._state.db)
        self.assertIsNone(candidate.snapshot.created_at)
        self.assertIsNone(candidate.snapshot.updated_at)
        self.assert_empty()

    def test_identical_retry_skips_preparation_and_returns_original_response(self):
        self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)
        original = self.committed()
        retry = self.deliver(prepare=Mock(side_effect=AssertionError("Replay parsed")))
        self.assertEqual(retry, ReceiptResult(ReceiptOutcome.REPLAY, 202, self.acknowledgment))
        self.assertEqual(self.committed(), original)

    def test_concurrent_identical_deliveries_insert_exactly_one_snapshot(self):
        barrier = Barrier(4)

        def contend(_):
            db = connections["default"]
            try:
                with db.cursor() as cursor:
                    cursor.execute("SELECT pg_backend_pid()")
                    pid = cursor.fetchone()[0]

                def prepare():
                    plan = self.prepare()
                    barrier.wait(timeout=10)
                    return plan

                return pid, self.deliver(prepare=prepare)
            finally:
                db.close()

        with ThreadPoolExecutor(max_workers=4) as workers:
            results = list(workers.map(contend, range(4)))
        self.assertEqual(len({pid for pid, _ in results}), 4)
        self.assertCountEqual([result.outcome for _, result in results],
                              [ReceiptOutcome.COMMITTED] + [ReceiptOutcome.REPLAY] * 3)
        self.assertEqual({(result.http_status, result.response_body) for _, result in results},
                         {(202, self.acknowledgment)})
        self.assert_single_output()

    def test_changed_body_or_inventory_route_conflicts_without_outputs(self):
        self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)
        original = self.committed()
        other_path = ("/api/v1/ingest/inventory/services/" if self.model is InventorySnapshot
                      else "/api/v1/ingest/inventory/")
        for changes in ({"raw_body": self.raw_body + b" "}, {"canonical_path": other_path}):
            with self.subTest(changes=changes):
                self.assertEqual(self.deliver(
                    prepare=Mock(side_effect=AssertionError("Conflict parsed")), **changes,
                ), ReceiptResult(ReceiptOutcome.CONFLICT))
                self.assertEqual(self.committed(), original)

    def test_failed_snapshot_insert_rolls_back_receipt(self):
        candidate = self.candidate(organization_uuid=uuid4())
        # The real deferred FK fails at COMMIT, rolling back the complete receipt.
        self.assertEqual(self.deliver(prepare=lambda: prepare_inventory_delivery(candidate)),
                         ReceiptResult(ReceiptOutcome.UNAVAILABLE))
        self.assert_empty()
        self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)
        self.assert_single_output()

    def test_error_after_snapshot_write_rolls_back_both(self):
        def fail_after_write(sender, **kwargs):
            raise RuntimeError("Public fixture post-save failure")

        post_save.connect(fail_after_write, sender=self.model, weak=False)
        try:
            self.assertEqual(self.deliver(), ReceiptResult(ReceiptOutcome.UNAVAILABLE))
        finally:
            post_save.disconnect(fail_after_write, sender=self.model)
        self.assert_empty()
        self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)
        self.assert_single_output()

    def test_snapshot_insert_database_error_rolls_back_receipt(self):
        candidate = self.candidate()
        candidate.snapshot.source_host = "x" * 256
        self.assertEqual(self.deliver(prepare=lambda: prepare_inventory_delivery(candidate)),
                         ReceiptResult(ReceiptOutcome.UNAVAILABLE))
        self.assert_empty()

    def test_failed_receipt_insert_never_attempts_snapshot_write(self):
        attempted = []

        def corrupt_receipt(execute, sql, params, many, context):
            if "INSERT INTO" in sql and "ingest_ingestreceipt" in sql:
                params = [*params[:5], b"bad hash", *params[6:]]
            if "INSERT INTO" in sql and self.model._meta.db_table in sql:
                attempted.append(sql)
            return execute(sql, params, many, context)

        with self.db.execute_wrapper(corrupt_receipt):
            self.assertEqual(self.deliver(), ReceiptResult(ReceiptOutcome.UNAVAILABLE))
        self.assertEqual(attempted, [])
        self.assert_empty()

    def test_commit_failure_before_commit_allows_retry_to_write_once(self):
        with patch.object(self.db, "commit", side_effect=OperationalError("Public commit failure")):
            self.assertEqual(self.deliver(), ReceiptResult(ReceiptOutcome.UNAVAILABLE))
        self.assert_empty()
        self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)
        self.assert_single_output()

    def test_uncertain_ack_after_real_commit_recovers_by_replay(self):
        commit = self.db.commit

        def uncertain_commit():
            commit()
            self.db.connection.close()
            raise OperationalError("Public uncertain acknowledgment")

        with patch.object(self.db, "commit", side_effect=uncertain_commit):
            self.assertEqual(self.deliver(), ReceiptResult(ReceiptOutcome.UNAVAILABLE))
        self.assert_single_output()
        original = self.committed()
        self.assertEqual(self.deliver(prepare=Mock(side_effect=AssertionError("Retry parsed"))),
                         ReceiptResult(ReceiptOutcome.REPLAY, 202, self.acknowledgment))
        self.assertEqual(self.committed(), original)

    def test_lost_success_response_recovers_by_replay(self):
        self.deliver()  # The caller discards the confirmed result.
        self.assert_single_output()
        original = self.committed()
        self.assertEqual(self.deliver(), ReceiptResult(ReceiptOutcome.REPLAY, 202, self.acknowledgment))
        self.assertEqual(self.committed(), original)

    def test_retry_after_hard_snapshot_deletion_does_not_recreate_output(self):
        self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)
        receipts, outputs = self.committed()
        self.model.objects.get(id=outputs[self.model][0][0]).delete(hard=True)
        self.assertEqual(self.committed(), (receipts, {InventorySnapshot: [], ServiceSnapshot: []}))
        self.assertEqual(self.deliver(prepare=Mock(side_effect=AssertionError("Pruned retry parsed"))),
                         ReceiptResult(ReceiptOutcome.REPLAY, 202, self.acknowledgment))
        self.assertEqual(self.committed(), (receipts, {InventorySnapshot: [], ServiceSnapshot: []}))

    def test_trusted_tenants_are_isolated_and_payload_identity_is_ignored(self):
        data = {**self.data, "organization_uuid": str(self.other_org.id),
                "organization_id": str(self.other_org.id), "delivery_id": str(uuid4())}
        self.raw_body = json.dumps(data).encode()
        self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)
        self.assert_single_output()
        second = self.deliver(
            organization_uuid=self.other_org.id,
            prepare=lambda: prepare_inventory_delivery(self.candidate(organization_uuid=self.other_org.id)),
        )
        self.assertEqual(second.outcome, ReceiptOutcome.COMMITTED)
        receipts, outputs = self.committed()
        self.assertEqual({row[0] for row in receipts}, {self.organization.id, self.other_org.id})
        self.assertEqual({row[1] for row in outputs[self.model]},
                         {self.organization.id, self.other_org.id})
        self.assertEqual(len(receipts), 2)
        self.assertEqual(len(outputs[self.model]), 2)
        for organization in (self.organization, self.other_org):
            self.assertEqual(self.deliver(
                organization_uuid=organization.id,
                prepare=Mock(side_effect=AssertionError("Tenant replay parsed")),
            ), ReceiptResult(ReceiptOutcome.REPLAY, 202, self.acknowledgment))

    def test_receipt_alias_is_used_for_the_real_insert_and_rollback(self):
        alias = "inventory_adapter_test"
        db = self.db.copy(alias=alias)
        connections[alias] = db
        statements = []

        def observe(execute, sql, params, many, context):
            if "INSERT INTO" in sql:
                statements.append((context["connection"].alias, sql))
            return execute(sql, params, many, context)

        def reject_default(execute, sql, params, many, context):
            raise AssertionError("Adapter used the default connection")

        try:
            with patch.object(type(self), "databases", self.databases | {alias}), \
                    self.db.execute_wrapper(reject_default), db.execute_wrapper(observe):
                # An injected post-save error must roll back on the alias as well.
                def fail_after_write(sender, **kwargs):
                    raise RuntimeError("Alias rollback fixture")

                post_save.connect(fail_after_write, sender=self.model, weak=False)
                try:
                    self.assertEqual(self.deliver(using=alias), ReceiptResult(ReceiptOutcome.UNAVAILABLE))
                finally:
                    post_save.disconnect(fail_after_write, sender=self.model)
                self.assert_empty()
                self.assertEqual(self.deliver(using=alias).outcome, ReceiptOutcome.COMMITTED)
                self.assertEqual(self.deliver(using=alias).outcome, ReceiptOutcome.REPLAY)
            self.assert_single_output()
            self.assertEqual(len(statements), 4)
            self.assertTrue(all(using == alias for using, _ in statements))
            self.assertEqual(sum(self.model._meta.db_table in sql for _, sql in statements), 2)
            self.assertEqual(sum("ingest_ingestreceipt" in sql for _, sql in statements), 2)
        finally:
            db.close()
            del connections[alias]

    @override_settings(ENABLE_GEO_LOOKUP=True)
    def test_real_signals_remain_connected_without_external_effects(self):
        events = []

        def observe_signal(sender, instance, using, **kwargs):
            events.append((sender, instance.id, using, kwargs.get("created")))

        pre_save.connect(observe_signal, sender=self.model, weak=False)
        post_save.connect(observe_signal, sender=self.model, weak=False)
        try:
            with ExitStack() as stack:
                traps = [stack.enter_context(patch(target, side_effect=AssertionError(target))) for target in (
                    "socket.socket.connect", "socket.create_connection",
                    "celery.app.task.Task.apply_async", "kombu.Producer.publish",
                    "apps.logs.tasks.enqueue_geoip_enrichment",
                    "apps.logs.signals.enqueue_geoip_enrichment",
                    "apps.logs.services.geoip.GeoIPService.enrich_log",
                    "django.db.backends.base.base.BaseDatabaseWrapper.on_commit",
                )]
                self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)
                self.assertEqual(self.deliver().outcome, ReceiptOutcome.REPLAY)
                for trap in traps:
                    trap.assert_not_called()
            self.assert_single_output()
            snapshot_id = self.committed()[1][self.model][0][0]
            self.assertEqual(events, [(self.model, snapshot_id, "default", None),
                                      (self.model, snapshot_id, "default", True)])
        finally:
            pre_save.disconnect(observe_signal, sender=self.model)
            post_save.disconnect(observe_signal, sender=self.model)

    def test_callback_transaction_violations_fail_closed(self):
        callback = Mock()

        def rollback(using):
            transaction.set_rollback(True, using=using)

        def hook(using):
            transaction.on_commit(callback, using=using)

        def premature_commit(using):
            connections[using].commit()

        def swallowed_database_error(using):
            try:
                with connections[using].cursor() as cursor:
                    cursor.execute("SELECT 1 / 0")
            except Exception:
                pass

        for violation in (rollback, hook, premature_commit, swallowed_database_error):
            with self.subTest(violation=violation.__name__):
                def bad_signal(sender, using, **kwargs):
                    violation(using)

                post_save.connect(bad_signal, sender=self.model, weak=False)
                try:
                    self.assertEqual(self.deliver(), ReceiptResult(ReceiptOutcome.UNAVAILABLE))
                finally:
                    post_save.disconnect(bad_signal, sender=self.model)
                self.assert_empty()
        callback.assert_not_called()

    def test_callback_returns_count_only_after_insert_and_propagates_failure(self):
        candidate = self.candidate()
        plan = prepare_inventory_delivery(candidate)
        with patch.object(candidate.snapshot, "save", side_effect=IntegrityError("Insert failed")):
            with self.assertRaises(IntegrityError):
                plan.persist(using="default")
        self.assert_empty()
        # The real callback returns one after the insert, still within the receipt transaction.
        counts = []

        def persist(*, using):
            counts.append(plan.persist(using=using))
            self.assertTrue(connections[using].in_atomic_block)
            self.assert_empty()
            with connections[using].cursor() as cursor:
                cursor.execute(f"SELECT count(*) FROM {self.model._meta.db_table}")
                self.assertEqual(cursor.fetchone(), (1,))
            return counts[-1]

        self.assertEqual(self.deliver(prepare=lambda: PreparedDelivery(
            plan.http_status, plan.response_body, persist,
        )).outcome, ReceiptOutcome.COMMITTED)
        self.assertEqual(counts, [1])
        self.assert_single_output(snapshot_id=candidate.snapshot.id)

    def test_persistence_forces_insert_instead_of_updating_a_saved_plan(self):
        plan = self.prepare()
        self.assertEqual(self.deliver(prepare=lambda: plan).outcome, ReceiptOutcome.COMMITTED)
        original = self.committed()
        with transaction.atomic(), self.assertRaises(IntegrityError):
            plan.persist(using="default")
        self.assertEqual(self.committed(), original)

    @override_settings(TIME_ZONE="Pacific/Honolulu")
    def test_validated_fields_and_explicit_utc_time_are_persisted_unchanged(self):
        data = {**self.data, self.time_field: 0}
        if self.model is InventorySnapshot:
            data["captured_at"] = 253402300799  # timestamp wins, including zero.
        self.raw_body = json.dumps(data).encode()
        self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)
        self.assert_single_output(captured=datetime(1970, 1, 1, tzinfo=timezone.utc))

    @override_settings(TIME_ZONE="Pacific/Honolulu")
    def test_default_content_time_uses_only_supplied_trusted_utc_sample(self):
        trusted = self.trusted_time.astimezone(timezone(timedelta(hours=5, minutes=30)))
        data = {self.content_field: self.data[self.content_field]}
        self.raw_body = json.dumps(data).encode()
        self.assertEqual(self.deliver(prepare=lambda: prepare_inventory_delivery(
            self.candidate(trusted_time=trusted),
        )).outcome, ReceiptOutcome.COMMITTED)
        self.assert_single_output(host="unknown")

    def test_invalid_prepared_input_creates_neither_receipt_nor_snapshot(self):
        for data in ({**self.data, self.time_field: True}, {**self.data, "server_name": ""},
                     {self.content_field: None}):
            with self.subTest(data=data):
                self.raw_body = json.dumps(data).encode()
                self.assertEqual(self.deliver(), ReceiptResult(ReceiptOutcome.REJECTED))
                self.assert_empty()


@skipUnless(connection.vendor == "postgresql", "Requires PostgreSQL transactions")
class InventoryPersistenceTests(_InventoryPersistenceContract, TransactionTestCase):
    preparer = staticmethod(prepare_inventory_v2)
    model = InventorySnapshot
    path = "/api/v1/ingest/inventory/"
    content_field, time_field = "payload", "timestamp"
    data = {"server_name": "host-å", "payload": {
        "os": "Linux", "ports": [22, 443], "nested": {"enabled": True, "extra": None},
    }}


@skipUnless(connection.vendor == "postgresql", "Requires PostgreSQL transactions")
class ServiceInventoryPersistenceTests(_InventoryPersistenceContract, TransactionTestCase):
    preparer = staticmethod(prepare_service_inventory_v2)
    model = ServiceSnapshot
    path = "/api/v1/ingest/inventory/services/"
    content_field, time_field = "services", "captured_at"
    data = {"server_name": "host-å", "services": [
        {"name": "ssh.service", "state": "active", "enabled": True},
        {"name": "example.service", "extra": {"value": None}},
    ]}

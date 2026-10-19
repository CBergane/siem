"""Real v2 log/discovery outputs under the PostgreSQL receipt transaction."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from threading import Barrier
from unittest import skipUnless
from unittest.mock import Mock, patch
from uuid import UUID, uuid4

from django.db import connection, connections, DatabaseError, IntegrityError, OperationalError, transaction
from django.db.models.signals import post_save, pre_save
from django.test import TransactionTestCase, override_settings

from apps.ingest.log_persistence import prepare_log_delivery
from apps.ingest.logs_v2 import (
    prepare_crowdsec_v2, prepare_fail2ban_v2, prepare_haproxy_v2, prepare_nginx_v2,
)
from apps.ingest.receipt_service import PreparedDelivery, ReceiptOutcome, ReceiptResult, deliver
from apps.ingest.test_logs_v2 import haproxy, nginx
from apps.ingest.test_security_logs_v2 import decision, fail2ban
from apps.logs.models import SecurityLog, ServerAlias
from apps.logs.services.server_discovery import ServerDiscoveryService
from apps.organizations.models import Organization


class _LogPersistenceContract:
    delivery_uuid = UUID("123e4567-e89b-42d3-a456-426614174000")
    trusted_time = datetime(2026, 10, 18, 13, 0, 0, 123456, tzinfo=timezone.utc)

    def setUp(self):
        super().setUp()
        self.db = connections["default"]
        self.organization = Organization.objects.create(name="Log A", slug="log-a")
        self.other_org = Organization.objects.create(name="Log B", slug="log-b")
        self.agent_uuid = uuid4()
        self.path = f"/api/v1/ingest/{self.source}/"
        self.raw_body = self.body([self.member()])

    def body(self, members, host="host-å", **extra):
        key = "decisions" if self.source == "crowdsec" else "logs"
        return json.dumps({key: members, "server_name": host, **extra}).encode()

    def candidate(self, **changes):
        return self.preparer(**{
            "raw_body": self.raw_body, "organization_uuid": self.organization.id,
            "delivery_uuid": self.delivery_uuid, "trusted_time": self.trusted_time, **changes,
        })

    def prepare(self):
        return prepare_log_delivery(self.candidate())

    def deliver(self, **changes):
        return deliver(**{
            "organization_uuid": self.organization.id, "agent_uuid": self.agent_uuid,
            "delivery_uuid": self.delivery_uuid, "method": "POST", "canonical_path": self.path,
            "raw_body": self.raw_body, "prepare": self.prepare, **changes,
        })

    def acknowledgment(self, count=1, rejected=()):
        return json.dumps({
            "delivery_id": str(self.delivery_uuid),
            "result": "partial" if count and rejected else "accepted" if count else "rejected",
            "accepted_count": count,
            "rejected": [{"index": index, "code": code} for index, code in rejected],
        }, separators=(",", ":")).encode()

    def committed(self):
        # A fresh physical connection cannot see the receipt transaction's writes.
        self.db.ensure_connection()
        db = self.db.copy()
        try:
            with db.cursor() as cursor:
                cursor.execute("SELECT pg_backend_pid()")
                self.assertNotEqual(cursor.fetchone()[0], self.db.connection.get_backend_pid())
                cursor.execute("""
                    SELECT organization_uuid, agent_uuid, delivery_uuid, method,
                           canonical_path, body_sha256, http_status, response_body
                    FROM ingest_ingestreceipt ORDER BY organization_uuid
                """)
                receipts = [(*row[:5], bytes(row[5]), row[6], bytes(row[7]))
                            for row in cursor.fetchall()]
                fields = SecurityLog._meta.concrete_fields
                columns = ", ".join(db.ops.quote_name(field.column) for field in fields)
                cursor.execute(f"SELECT {columns} FROM logs_securitylog ORDER BY id")
                logs = [dict(zip((field.attname for field in fields), row)) for row in cursor.fetchall()]
                for log in logs:
                    log["metadata"] = json.loads(log["metadata"])
                cursor.execute("SELECT * FROM logs_serveralias ORDER BY id")
                servers = [dict(zip((column[0] for column in cursor.description), row))
                           for row in cursor.fetchall()]
                return receipts, logs, servers
        finally:
            db.close()

    def assert_empty(self):
        self.assertEqual(self.committed(), ([], [], []))

    def assert_outputs(self, candidate, *, discovered=True):
        receipts, logs, servers = self.committed()
        self.assertEqual(receipts, [(
            self.organization.id, self.agent_uuid, self.delivery_uuid, "POST", self.path,
            hashlib.sha256(self.raw_body).digest(), 202, candidate.response_body,
        )])
        self.assertEqual({log["id"] for log in logs}, {log.id for log in candidate.logs})
        by_id = {log["id"]: log for log in logs}
        for log in candidate.logs:
            self.assertEqual(by_id[log.id], {
                field.attname: getattr(log, field.attname) for field in SecurityLog._meta.concrete_fields
            })
        self.assertEqual(len(servers), int(bool(candidate.logs) and discovered))
        if servers:
            server = servers[0]
            self.assertEqual((server["organization_id"], server["original_hostname"], server["display_name"]),
                             (self.organization.id, candidate.server_name, candidate.server_name))

    @contextmanager
    def explicit_alias(self):
        alias = "log_adapter_test"
        db = self.db.copy(alias=alias)
        connections[alias] = db

        def reject_default(execute, sql, params, many, context):
            raise AssertionError("Adapter used the default connection")

        try:
            with patch.object(type(self), "databases", self.databases | {alias}), \
                    self.db.execute_wrapper(reject_default), \
                    patch("django.db.router.db_for_read", return_value="default"), \
                    patch("django.db.router.db_for_write", return_value="default"):
                yield alias, db
        finally:
            db.close()
            del connections[alias]

    def test_first_receipt_logs_and_discovery_become_visible_only_at_commit(self):
        candidate = self.candidate()
        commit = self.db.commit

        def observe_commit():
            self.assert_empty()
            commit()
            self.assert_outputs(candidate)

        with patch.object(self.db, "commit", side_effect=observe_commit) as commits:
            result = self.deliver(prepare=lambda: prepare_log_delivery(candidate))
        self.assertEqual(result, ReceiptResult(ReceiptOutcome.COMMITTED, 202, self.acknowledgment()))
        self.assertEqual(commits.call_count, 1)
        self.assert_outputs(candidate)

    def test_single_member_and_multi_member_batches_preserve_every_field(self):
        for size in (1, 3, 1000):
            with self.subTest(size=size):
                self.delivery_uuid = uuid4()
                self.raw_body = self.body([self.member()] * size)
                candidate = self.candidate()
                result = self.deliver(prepare=lambda: prepare_log_delivery(candidate))
                self.assertEqual(result, ReceiptResult(ReceiptOutcome.COMMITTED, 202,
                                                       self.acknowledgment(size)))
                logs = SecurityLog.objects.filter(id__in=[log.id for log in candidate.logs])
                self.assertEqual(logs.count(), size)
                by_id = {log.id: log for log in candidate.logs}
                for saved in logs:
                    original = by_id[saved.id]
                    for field in SecurityLog._meta.concrete_fields:
                        self.assertEqual(getattr(saved, field.attname), getattr(original, field.attname))
        self.assertEqual(ServerAlias.objects.count(), 1)

    def test_mixed_batch_persists_only_accepted_members_and_exact_rejections(self):
        invalid = {} if self.source == "crowdsec" else "private invalid line"
        code = "invalid_member" if self.source == "crowdsec" else "parse_error"
        self.raw_body = self.body([self.member(), None, invalid, self.member()])
        candidate = self.candidate()
        expected = self.acknowledgment(2, ((1, "invalid_member"), (2, code)))
        self.assertEqual(candidate.response_body, expected)
        result = self.deliver(prepare=lambda: prepare_log_delivery(candidate))
        self.assertEqual(result, ReceiptResult(ReceiptOutcome.COMMITTED, 202, expected))
        self.assert_outputs(candidate)
        original = self.committed()
        self.assertEqual(self.deliver(prepare=Mock(side_effect=AssertionError("Replay parsed"))),
                         ReceiptResult(ReceiptOutcome.REPLAY, 202, expected))
        self.assertEqual(self.committed(), original)

    def test_fully_rejected_nonempty_batch_commits_receipt_without_discovery_or_log_sql(self):
        self.raw_body = self.body([None, None])
        candidate = self.candidate()
        writes = []

        def observe(execute, sql, params, many, context):
            if "INSERT INTO" in sql:
                writes.append(sql)
            return execute(sql, params, many, context)

        with patch.object(ServerDiscoveryService, "discover_or_update_server") as discovery, \
                self.db.execute_wrapper(observe):
            result = self.deliver(prepare=lambda: prepare_log_delivery(candidate))
            self.assertEqual(result, ReceiptResult(ReceiptOutcome.COMMITTED, 202,
                self.acknowledgment(0, ((0, "invalid_member"), (1, "invalid_member")))))
            original = self.committed()
            self.assertEqual(self.deliver(prepare=Mock(side_effect=AssertionError("Replay parsed"))),
                             ReceiptResult(ReceiptOutcome.REPLAY, 202, candidate.response_body))
            discovery.assert_not_called()
        self.assertEqual(self.committed(), original)
        self.assertEqual(len(writes), 1)
        self.assertIn("ingest_ingestreceipt", writes[0])
        self.assert_outputs(candidate, discovered=False)

    def test_binding_is_pure_and_preserves_original_bytes(self):
        candidate = self.candidate()
        before = deepcopy(candidate.logs[0].__dict__)
        with self.assertNumQueries(0), patch(
            "django.utils.timezone.now", side_effect=AssertionError("Binding sampled clock"),
        ), patch.object(SecurityLog, "save", side_effect=AssertionError("Binding saved")):
            plan = prepare_log_delivery(candidate)
        self.assertIsInstance(plan, PreparedDelivery)
        self.assertEqual(plan.http_status, 202)
        self.assertIs(plan.response_body, candidate.response_body)
        self.assertEqual(plan.response_body, self.acknowledgment())
        self.assertEqual(self.deliver(prepare=lambda: plan).outcome, ReceiptOutcome.COMMITTED)
        state = before.pop("_state")
        after = {key: value for key, value in candidate.logs[0].__dict__.items() if key != "_state"}
        self.assertEqual(after, before)
        self.assertEqual((candidate.logs[0]._state.adding, candidate.logs[0]._state.db,
                          candidate.logs[0]._state.fields_cache),
                         (state.adding, state.db, state.fields_cache))
        self.assert_outputs(candidate)

    def test_exact_replay_does_not_duplicate_outputs_or_refresh_discovery(self):
        self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)
        original = self.committed()
        with patch.object(ServerDiscoveryService, "discover_or_update_server") as discovery:
            retry = self.deliver(prepare=Mock(side_effect=AssertionError("Replay parsed")))
            discovery.assert_not_called()
        self.assertEqual(retry, ReceiptResult(ReceiptOutcome.REPLAY, 202, self.acknowledgment()))
        self.assertEqual(self.committed(), original)

    def test_four_concurrent_same_delivery_requests_commit_one_complete_output_set(self):
        self.raw_body = self.body([self.member(), self.member()])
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
                         {(202, self.acknowledgment(2))})
        receipts, logs, servers = self.committed()
        self.assertEqual((len(receipts), len(logs), len(servers)), (1, 2, 1))

    def test_changed_body_and_each_changed_log_route_conflict(self):
        self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)
        original = self.committed()
        changes = [{"raw_body": self.raw_body + b" "}] + [
            {"canonical_path": f"/api/v1/ingest/{source}/"}
            for source in ("nginx", "haproxy", "crowdsec", "fail2ban") if source != self.source
        ]
        for change in changes:
            with self.subTest(change=change):
                self.assertEqual(self.deliver(
                    prepare=Mock(side_effect=AssertionError("Conflict parsed")), **change,
                ), ReceiptResult(ReceiptOutcome.CONFLICT))
                self.assertEqual(self.committed(), original)

    def test_receipt_insert_failure_prevents_any_log_or_discovery_write(self):
        writes = []

        def fail_receipt(execute, sql, params, many, context):
            if "INSERT INTO" in sql:
                writes.append(sql)
            if "INSERT INTO" in sql and "ingest_ingestreceipt" in sql:
                params = [*params[:5], b"bad hash", *params[6:]]
            return execute(sql, params, many, context)

        with self.db.execute_wrapper(fail_receipt):
            self.assertEqual(self.deliver(), ReceiptResult(ReceiptOutcome.UNAVAILABLE))
        self.assertEqual(len(writes), 1)
        self.assertIn("ingest_ingestreceipt", writes[0])
        self.assert_empty()

    def test_failure_before_log_insertion_rolls_back_receipt(self):
        def fail_insert(execute, sql, params, many, context):
            if "INSERT INTO" in sql and "logs_securitylog" in sql:
                return execute("SELECT 1 / 0", None, False, context)
            return execute(sql, params, many, context)

        with self.db.execute_wrapper(fail_insert):
            self.assertEqual(self.deliver(), ReceiptResult(ReceiptOutcome.UNAVAILABLE))
        self.assert_empty()
        self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)

    def test_real_database_failure_during_partial_batch_rolls_back_everything(self):
        self.raw_body = self.body([self.member(), self.member(), self.member()])
        candidate = self.candidate()
        # The second row's trigger confirms the first row exists inside this transaction.
        with self.db.cursor() as cursor:
            cursor.execute("""
                CREATE FUNCTION log_adapter_partial_failure() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                    IF NEW.id = '%s'::uuid THEN
                        IF NOT EXISTS (SELECT 1 FROM logs_securitylog WHERE id = '%s'::uuid) THEN
                            RAISE EXCEPTION 'First row was not inserted';
                        END IF;
                        PERFORM 1 / 0;
                    END IF;
                    RETURN NEW;
                END $$
            """ % (candidate.logs[1].id, candidate.logs[0].id))
            cursor.execute("""
                CREATE TRIGGER log_adapter_partial BEFORE INSERT ON logs_securitylog
                FOR EACH ROW EXECUTE FUNCTION log_adapter_partial_failure()
            """)
        failures = []

        def observe(execute, sql, params, many, context):
            try:
                return execute(sql, params, many, context)
            except DatabaseError as error:
                failures.append(error.__cause__.pgcode)
                raise

        try:
            with self.db.execute_wrapper(observe):
                result = self.deliver(prepare=lambda: prepare_log_delivery(candidate))
            self.assertEqual(result, ReceiptResult(ReceiptOutcome.UNAVAILABLE))
            self.assertEqual(failures, ["22012"])
            self.assert_empty()
        finally:
            with self.db.cursor() as cursor:
                cursor.execute("DROP TRIGGER log_adapter_partial ON logs_securitylog")
                cursor.execute("DROP FUNCTION log_adapter_partial_failure()")
        self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)
        self.assertEqual(SecurityLog.objects.count(), 3)

    def test_discovery_select_insert_and_update_failures_roll_back_complete_write_set(self):
        for operation in ("SELECT", "INSERT", "UPDATE"):
            with self.subTest(operation=operation):
                if operation == "UPDATE":
                    ServerAlias.objects.create(
                        organization=self.organization, original_hostname="host-å", display_name="Custom",
                        last_seen=self.trusted_time - timedelta(days=1),
                    )
                original = self.committed()

                def fail_discovery(execute, sql, params, many, context):
                    if sql.startswith(operation) and '"logs_serveralias"' in sql:
                        return execute("SELECT 1 / 0", None, False, context)
                    return execute(sql, params, many, context)

                with self.db.execute_wrapper(fail_discovery):
                    self.assertEqual(self.deliver(), ReceiptResult(ReceiptOutcome.UNAVAILABLE))
                self.assertEqual(self.committed(), original)

    def test_error_after_discovery_create_or_update_rolls_back_logs_and_server_changes(self):
        discover = ServerDiscoveryService.discover_or_update_server

        def fail_after_discovery(*args, **kwargs):
            discover(*args, **kwargs)
            self.assertEqual(SecurityLog.objects.using(kwargs["using"]).count(), 1)
            raise RuntimeError("Public post-discovery failure")

        for existing in (False, True):
            with self.subTest(existing=existing):
                if existing:
                    ServerAlias.objects.create(
                        organization=self.organization, original_hostname="host-å", display_name="Custom",
                        last_seen=self.trusted_time - timedelta(days=1),
                    )
                original = self.committed()
                with patch.object(ServerDiscoveryService, "discover_or_update_server",
                                  side_effect=fail_after_discovery):
                    self.assertEqual(self.deliver(), ReceiptResult(ReceiptOutcome.UNAVAILABLE))
                self.assertEqual(self.committed(), original)

    def test_commit_failure_rolls_back_receipt_logs_and_new_discovery(self):
        with patch.object(self.db, "commit", side_effect=OperationalError("Public commit failure")):
            self.assertEqual(self.deliver(), ReceiptResult(ReceiptOutcome.UNAVAILABLE))
        self.assert_empty()
        self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)

    def test_real_deferred_log_foreign_key_failure_at_commit_rolls_back_receipt_and_discovery(self):
        candidate = self.candidate(organization_uuid=uuid4())
        self.assertEqual(self.deliver(prepare=lambda: prepare_log_delivery(candidate)),
                         ReceiptResult(ReceiptOutcome.UNAVAILABLE))
        self.assert_empty()

    def test_uncertain_ack_after_successful_commit_recovers_by_exact_replay(self):
        commit = self.db.commit

        def uncertain_commit():
            commit()
            self.db.connection.close()
            raise OperationalError("Public lost commit acknowledgment")

        with patch.object(self.db, "commit", side_effect=uncertain_commit):
            self.assertEqual(self.deliver(), ReceiptResult(ReceiptOutcome.UNAVAILABLE))
        original = self.committed()
        self.assertEqual(tuple(map(len, original)), (1, 1, 1))
        self.assertEqual(self.deliver(prepare=Mock(side_effect=AssertionError("Retry parsed"))),
                         ReceiptResult(ReceiptOutcome.REPLAY, 202, self.acknowledgment()))
        self.assertEqual(self.committed(), original)

    def test_lost_success_response_does_not_repeat_outputs(self):
        self.deliver()  # Simulate the caller discarding its confirmed acknowledgment.
        original = self.committed()
        self.assertEqual(tuple(map(len, original)), (1, 1, 1))
        self.assertEqual(self.deliver(), ReceiptResult(ReceiptOutcome.REPLAY, 202, self.acknowledgment()))
        self.assertEqual(self.committed(), original)

    def test_replay_after_soft_deletion_and_hard_pruning_never_recreates_logs(self):
        self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)
        log = SecurityLog.objects.get()
        log.delete()
        self.assertFalse(SecurityLog.objects.exists())
        self.assertEqual(SecurityLog.all_objects.count(), 1)
        for hard in (False, True):
            if hard:
                log.delete(hard=True)
            original = self.committed()
            self.assertEqual(self.deliver(prepare=Mock(side_effect=AssertionError("Pruned retry parsed"))),
                             ReceiptResult(ReceiptOutcome.REPLAY, 202, self.acknowledgment()))
            self.assertEqual(self.committed(), original)

    def test_authenticated_ownership_isolated_for_same_delivery_agent_and_hostname(self):
        self.raw_body = self.body([self.member()], organization_id=str(self.other_org.id),
                                  organization_uuid=str(self.other_org.id), delivery_id=str(uuid4()))
        self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)
        candidate = self.candidate(organization_uuid=self.other_org.id)
        self.assertEqual(self.deliver(
            organization_uuid=self.other_org.id, prepare=lambda: prepare_log_delivery(candidate),
        ).outcome, ReceiptOutcome.COMMITTED)
        receipts, logs, servers = self.committed()
        self.assertEqual(tuple(map(len, (receipts, logs, servers))), (2, 2, 2))
        self.assertEqual({row[0] for row in receipts}, {self.organization.id, self.other_org.id})
        self.assertEqual({row["organization_id"] for row in logs},
                         {self.organization.id, self.other_org.id})
        self.assertEqual(set(ServerAlias.objects.values_list("organization_id", flat=True)),
                         {self.organization.id, self.other_org.id})
        for organization in (self.organization, self.other_org):
            self.assertEqual(self.deliver(
                organization_uuid=organization.id, prepare=Mock(side_effect=AssertionError("Replay parsed")),
            ), ReceiptResult(ReceiptOutcome.REPLAY, 202, self.acknowledgment()))

    def test_explicit_alias_covers_inserts_discovery_updates_replay_and_rollback(self):
        server = ServerAlias.objects.create(
            organization=self.organization, original_hostname="host-å", display_name="Custom",
            last_seen=self.trusted_time - timedelta(days=1),
        )
        original = self.committed()
        statements = []

        def observe(execute, sql, params, many, context):
            statements.append((context["connection"].alias, sql))
            return execute(sql, params, many, context)

        with self.explicit_alias() as (alias, db), db.execute_wrapper(observe):
            with patch.object(db, "commit", side_effect=OperationalError("Alias commit failure")):
                self.assertEqual(self.deliver(using=alias), ReceiptResult(ReceiptOutcome.UNAVAILABLE))
            self.assertEqual(self.committed(), original)
            self.assertEqual(self.deliver(using=alias).outcome, ReceiptOutcome.COMMITTED)
            self.assertEqual(self.deliver(using=alias).outcome, ReceiptOutcome.REPLAY)
            self.delivery_uuid = uuid4()
            self.raw_body = self.body([self.member()], host="alias-new")
            self.assertEqual(self.deliver(using=alias).outcome, ReceiptOutcome.COMMITTED)
        self.assertTrue(statements)
        self.assertTrue(all(using == alias for using, _ in statements))
        self.assertTrue(any(sql.startswith("UPDATE") and "logs_serveralias" in sql for _, sql in statements))
        self.assertTrue(any(sql.startswith("INSERT") and "logs_serveralias" in sql for _, sql in statements))
        server.refresh_from_db()
        self.assertEqual(server.display_name, "Custom")
        self.assertGreater(server.last_seen, self.trusted_time - timedelta(days=1))
        self.assertEqual(tuple(map(len, self.committed())), (2, 2, 2))

    def test_no_save_signals_network_geoip_celery_or_commit_hooks_and_v1_signal_stays_connected(self):
        signals = []

        def observe_signal(sender, **kwargs):
            signals.append(sender)

        pre_save.connect(observe_signal, sender=SecurityLog, weak=False)
        post_save.connect(observe_signal, sender=SecurityLog, weak=False)
        self.db.ensure_connection()
        try:
            with ExitStack() as stack:
                traps = [stack.enter_context(patch(target, side_effect=AssertionError(target))) for target in (
                    "socket.socket.connect", "socket.create_connection", "socket.getaddrinfo",
                    "celery.app.task.Task.apply_async", "kombu.Producer.publish",
                    "apps.logs.tasks.enqueue_geoip_enrichment",
                    "apps.logs.signals.enqueue_geoip_enrichment",
                    "apps.logs.services.geoip.GeoIPService.enrich_log",
                    "django.db.transaction.on_commit",
                    "django.db.backends.base.base.BaseDatabaseWrapper.on_commit",
                )]
                self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)
                self.assertEqual(self.deliver().outcome, ReceiptOutcome.REPLAY)
                self.assertEqual(signals, [])
                self.assertEqual(self.db.run_on_commit, [])
                for trap in traps:
                    trap.assert_not_called()
            # Normal v1 saves still reach the production enrichment receiver.
            with patch("apps.logs.signals.enqueue_geoip_enrichment", return_value=False) as enqueue:
                log = self.candidate().logs[0]
                log.save(force_insert=True)
                enqueue.assert_called_once_with(log, allow_sync=True)
            self.assertEqual(signals, [SecurityLog, SecurityLog])
        finally:
            pre_save.disconnect(observe_signal, sender=SecurityLog)
            post_save.disconnect(observe_signal, sender=SecurityLog)

    def test_callback_returns_actual_count_only_after_all_writes_and_propagates_errors(self):
        candidate = self.candidate()
        plan = prepare_log_delivery(candidate)
        counts = []

        def persist(*, using):
            counts.append(plan.persist(using=using))
            self.assertTrue(connections[using].in_atomic_block)
            self.assertEqual(len(connections[using].atomic_blocks), 1)
            self.assertEqual(connections[using].run_on_commit, [])
            self.assertEqual(SecurityLog.objects.using(using).count(), 1)
            self.assertEqual(ServerAlias.objects.using(using).count(), 1)
            self.assert_empty()
            return counts[-1]

        self.assertEqual(self.deliver(prepare=lambda: PreparedDelivery(
            plan.http_status, plan.response_body, persist,
        )).outcome, ReceiptOutcome.COMMITTED)
        self.assertEqual(counts, [1])
        self.assert_outputs(candidate)
        # A reused plan must fail a normal UUID uniqueness check, never update/ignore it.
        with transaction.atomic(), self.assertRaises(IntegrityError):
            plan.persist(using="default")
        self.assert_outputs(candidate)

    def test_callback_propagates_discovery_error_to_its_transaction_owner(self):
        plan = self.prepare()
        with self.assertRaisesRegex(RuntimeError, "Discovery failed"):
            with transaction.atomic(), patch.object(
                ServerDiscoveryService, "discover_or_update_server",
                side_effect=RuntimeError("Discovery failed"),
            ):
                plan.persist(using="default")
        self.assert_empty()

    def test_hostname_exclusions_keep_logs_and_do_not_create_discovery_rows(self):
        for host in ("unknown", "nginx", "haproxy", "crowdsec", "fail2ban"):
            with self.subTest(host=host):
                self.delivery_uuid = uuid4()
                self.raw_body = self.body([self.member()], host=host)
                self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)
        self.assertEqual(SecurityLog.objects.count(), 5)
        self.assertFalse(ServerAlias.objects.exists())


@skipUnless(connection.vendor == "postgresql", "Requires PostgreSQL transactions")
@override_settings(TIME_ZONE="UTC", ENABLE_GEO_LOOKUP=True)
class NginxLogPersistenceTests(_LogPersistenceContract, TransactionTestCase):
    source = "nginx"
    preparer = staticmethod(prepare_nginx_v2)
    member = staticmethod(nginx)


@skipUnless(connection.vendor == "postgresql", "Requires PostgreSQL transactions")
@override_settings(TIME_ZONE="UTC", ENABLE_GEO_LOOKUP=True)
class HAProxyLogPersistenceTests(_LogPersistenceContract, TransactionTestCase):
    source = "haproxy"
    preparer = staticmethod(prepare_haproxy_v2)
    member = staticmethod(haproxy)


@skipUnless(connection.vendor == "postgresql", "Requires PostgreSQL transactions")
@override_settings(TIME_ZONE="UTC", ENABLE_GEO_LOOKUP=True)
class CrowdSecLogPersistenceTests(_LogPersistenceContract, TransactionTestCase):
    source = "crowdsec"
    preparer = staticmethod(prepare_crowdsec_v2)
    member = staticmethod(decision)


@skipUnless(connection.vendor == "postgresql", "Requires PostgreSQL transactions")
@override_settings(TIME_ZONE="UTC", ENABLE_GEO_LOOKUP=True)
class Fail2banLogPersistenceTests(_LogPersistenceContract, TransactionTestCase):
    source = "fail2ban"
    preparer = staticmethod(prepare_fail2ban_v2)
    member = staticmethod(fail2ban)

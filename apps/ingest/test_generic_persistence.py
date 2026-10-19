"""Single generic log outputs under real PostgreSQL receipt transactions."""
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

from apps.ingest.generic_v2 import prepare_generic_log_v2
from apps.ingest.generic_persistence import prepare_generic_log_delivery
from apps.ingest.logs_v2 import LogValidationError
from apps.ingest.receipt_service import PreparedDelivery, ReceiptOutcome, ReceiptResult, _validate_plan, deliver
from apps.ingest.test_logs_v2 import haproxy, nginx
from apps.ingest.test_security_logs_v2 import decision, fail2ban
from apps.logs.models import SecurityLog, ServerAlias
from apps.logs.services.server_discovery import ServerDiscoveryService
from apps.organizations.models import Organization


class _GenericPersistenceContract:
    delivery_uuid = UUID("123e4567-e89b-42d3-a456-426614174000")
    trusted_time = datetime(2026, 10, 18, 13, 0, 0, 123456, tzinfo=timezone.utc)
    path = "/api/v1/ingest/log/"

    def setUp(self):
        super().setUp()
        self.db = connections["default"]
        self.organization = Organization.objects.create(name="Generic A", slug="generic-a")
        self.other_org = Organization.objects.create(name="Generic B", slug="generic-b")
        self.agent_uuid = uuid4()
        self.raw_body = self.body(self.member())

    def body(self, message, host="host-å", **extra):
        return json.dumps({
            "source_type": self.source, "message": message, "server_name": host, **extra,
        }).encode()

    def candidate(self, **changes):
        return prepare_generic_log_v2(**{
            "raw_body": self.raw_body, "organization_uuid": self.organization.id,
            "delivery_uuid": self.delivery_uuid, "trusted_time": self.trusted_time, **changes,
        })

    def prepare(self):
        return prepare_generic_log_delivery(self.candidate())

    def deliver(self, **changes):
        return deliver(**{
            "organization_uuid": self.organization.id, "agent_uuid": self.agent_uuid,
            "delivery_uuid": self.delivery_uuid, "method": "POST", "canonical_path": self.path,
            "raw_body": self.raw_body, "prepare": self.prepare, **changes,
        })

    def acknowledgment(self, log_id):
        return (b'{"delivery_id":"' + str(self.delivery_uuid).encode()
                + b'","result":"accepted","accepted_count":1,"rejected":[],"log_id":"'
                + str(log_id).encode() + b'"}')

    def committed(self):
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
            hashlib.sha256(self.raw_body).digest(), 201, candidate.response_body,
        )])
        self.assertEqual(logs, [{
            field.attname: getattr(candidate.log, field.attname)
            for field in SecurityLog._meta.concrete_fields
        }])
        self.assertEqual(str(logs[0]["id"]), json.loads(candidate.response_body)["log_id"])
        self.assertEqual(len(servers), int(discovered))
        if servers:
            server = servers[0]
            self.assertEqual((server["organization_id"], server["original_hostname"], server["display_name"]),
                             (self.organization.id, candidate.server_name, candidate.server_name))
            self.assertEqual(server["description"], "Auto-discovered server")
            self.assertTrue(server["is_active"])
            self.assertIsNotNone(server["last_seen"])

    @contextmanager
    def explicit_alias(self):
        alias = "generic_adapter_test"
        db = self.db.copy(alias=alias)
        connections[alias] = db

        def reject_default(execute, sql, params, many, context):
            raise AssertionError("Generic adapter used the default connection")

        try:
            with patch.object(type(self), "databases", self.databases | {alias}), \
                    self.db.execute_wrapper(reject_default), \
                    patch("django.db.router.db_for_read", return_value="default"), \
                    patch("django.db.router.db_for_write", return_value="default"):
                yield alias, db
        finally:
            db.close()
            del connections[alias]

    def test_first_delivery_preserves_exact_201_bytes_uuid_and_every_field_only_at_commit(self):
        candidate = self.candidate()
        expected = self.acknowledgment(candidate.log.id)
        self.assertEqual(candidate.response_body, expected)
        commit = self.db.commit

        def observe_commit():
            self.assert_empty()
            commit()
            self.assert_outputs(candidate)

        plan = prepare_generic_log_delivery(candidate)
        self.assertEqual(_validate_plan(plan, self.delivery_uuid, self.path), 1)
        with patch.object(self.db, "commit", side_effect=observe_commit) as commits:
            result = self.deliver(prepare=lambda: plan)
        self.assertEqual(result, ReceiptResult(ReceiptOutcome.COMMITTED, 201, expected))
        self.assertIs(plan.response_body, candidate.response_body)
        self.assertEqual(commits.call_count, 1)
        self.assert_outputs(candidate)

    def test_binding_and_persistence_leave_all_prepared_model_state_unchanged(self):
        candidate = self.candidate()
        before = deepcopy(candidate.log.__dict__)
        with self.assertNumQueries(0), patch(
            "django.utils.timezone.now", side_effect=AssertionError("Binding sampled clock"),
        ), patch.object(SecurityLog, "save", side_effect=AssertionError("Binding saved")):
            plan = prepare_generic_log_delivery(candidate)
        self.assertIsInstance(plan, PreparedDelivery)
        self.assertEqual(plan.http_status, 201)
        self.assertIs(plan.response_body, candidate.response_body)
        self.assertEqual(self.deliver(prepare=lambda: plan).outcome, ReceiptOutcome.COMMITTED)
        state = before.pop("_state")
        self.assertEqual({k: v for k, v in candidate.log.__dict__.items() if k != "_state"}, before)
        self.assertEqual((candidate.log._state.adding, candidate.log._state.db,
                          candidate.log._state.fields_cache),
                         (state.adding, state.db, state.fields_cache))
        self.assert_outputs(candidate)

    def test_exact_replay_returns_original_uuid_even_when_new_preparation_differs(self):
        candidate = self.candidate()
        self.assertEqual(self.deliver(prepare=lambda: prepare_generic_log_delivery(candidate)),
                         ReceiptResult(ReceiptOutcome.COMMITTED, 201, candidate.response_body))
        original = self.committed()
        replacement = self.candidate(trusted_time=self.trusted_time + timedelta(days=1))
        self.assertNotEqual(replacement.log.id, candidate.log.id)
        self.assertNotEqual(replacement.response_body, candidate.response_body)
        self.assertEqual(self.deliver(prepare=lambda: prepare_generic_log_delivery(replacement)),
                         ReceiptResult(ReceiptOutcome.REPLAY, 201, candidate.response_body))
        with patch.object(ServerDiscoveryService, "discover_or_update_server") as discovery:
            self.assertEqual(self.deliver(prepare=Mock(side_effect=LogValidationError())),
                             ReceiptResult(ReceiptOutcome.REPLAY, 201, candidate.response_body))
            discovery.assert_not_called()
        self.assertEqual(self.committed(), original)

    def test_four_physical_writers_commit_one_log_and_return_the_winners_uuid(self):
        barrier = Barrier(4)

        def contend(_):
            db = connections["default"]
            try:
                with db.cursor() as cursor:
                    cursor.execute("SELECT pg_backend_pid()")
                    pid = cursor.fetchone()[0]
                candidate = self.candidate()

                def prepare():
                    plan = prepare_generic_log_delivery(candidate)
                    barrier.wait(timeout=10)
                    return plan

                return pid, candidate, self.deliver(prepare=prepare)
            finally:
                db.close()

        with ThreadPoolExecutor(max_workers=4) as workers:
            results = list(workers.map(contend, range(4)))
        self.assertEqual(len({pid for pid, _, _ in results}), 4)
        self.assertEqual(len({candidate.log.id for _, candidate, _ in results}), 4)
        self.assertCountEqual([result.outcome for _, _, result in results],
                              [ReceiptOutcome.COMMITTED] + [ReceiptOutcome.REPLAY] * 3)
        winner = next(candidate for _, candidate, result in results
                      if result.outcome == ReceiptOutcome.COMMITTED)
        self.assertEqual({(result.http_status, result.response_body) for _, _, result in results},
                         {(201, self.acknowledgment(winner.log.id))})
        self.assert_outputs(winner)

    def test_changed_body_and_every_other_route_conflict_without_new_outputs(self):
        self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)
        original = self.committed()
        changes = [{"raw_body": self.raw_body + b" "}] + [
            {"canonical_path": f"/api/v1/ingest/{suffix}/"}
            for suffix in ("nginx", "haproxy", "crowdsec", "fail2ban", "inventory", "inventory/services")
        ]
        for change in changes:
            with self.subTest(change=change):
                self.assertEqual(self.deliver(
                    prepare=Mock(side_effect=AssertionError("Conflict prepared")), **change,
                ), ReceiptResult(ReceiptOutcome.CONFLICT))
                self.assertEqual(self.committed(), original)

    def test_invalid_message_rejects_whole_request_before_binding_receipt_or_output_insertion(self):
        malformed = {} if self.source == "crowdsec" else "unparseable log message"
        bad_bodies = (b"not JSON", b"[]", self.body(None), self.body([self.member()]),
                      self.body(malformed), self.body(self.member(), source_type="unsupported"))
        for raw_body in bad_bodies:
            with self.subTest(raw_body=raw_body):
                writes, client_errors = [], []

                def prepare():
                    try:
                        return prepare_generic_log_delivery(self.candidate(raw_body=raw_body))
                    except LogValidationError as error:
                        client_errors.append((error.http_status, error.code))
                        raise

                def observe(execute, sql, params, many, context):
                    if sql.startswith("INSERT"):
                        writes.append(sql)
                    return execute(sql, params, many, context)

                with self.db.execute_wrapper(observe):
                    self.assertEqual(self.deliver(raw_body=raw_body, prepare=prepare),
                                     ReceiptResult(ReceiptOutcome.REJECTED))
                self.assertEqual(client_errors, [(400, "invalid_payload")])
                self.assertEqual(writes, [])
                self.assert_empty()

    def test_real_post_insert_trigger_failure_rolls_back_inserted_log_and_receipt(self):
        with self.db.cursor() as cursor:
            cursor.execute("""
                CREATE FUNCTION generic_adapter_failure() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                    IF NOT EXISTS (SELECT 1 FROM logs_securitylog WHERE id = NEW.id)
                       OR NOT EXISTS (SELECT 1 FROM ingest_ingestreceipt) THEN
                        RAISE EXCEPTION 'Missing in-transaction output';
                    END IF;
                    PERFORM 1 / 0;
                    RETURN NEW;
                END $$
            """)
            cursor.execute("""
                CREATE TRIGGER generic_adapter_failure AFTER INSERT ON logs_securitylog
                FOR EACH ROW EXECUTE FUNCTION generic_adapter_failure()
            """)
        failures = []

        def observe_failure(execute, sql, params, many, context):
            try:
                return execute(sql, params, many, context)
            except DatabaseError as error:
                failures.append(error.__cause__.pgcode)
                raise

        try:
            with self.db.execute_wrapper(observe_failure):
                self.assertEqual(self.deliver(), ReceiptResult(ReceiptOutcome.UNAVAILABLE))
            self.assertEqual(failures, ["22012"])
            self.assert_empty()
        finally:
            with self.db.cursor() as cursor:
                cursor.execute("DROP TRIGGER generic_adapter_failure ON logs_securitylog")
                cursor.execute("DROP FUNCTION generic_adapter_failure()")
        self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)

    def test_real_deferred_log_foreign_key_commit_failure_rolls_back_receipt(self):
        self.raw_body = self.body(self.member(), host="unknown")
        candidate = self.candidate(organization_uuid=uuid4())
        failures = []
        commit = self.db.commit

        def observe_commit():
            self.assert_empty()
            try:
                commit()
            except IntegrityError as error:
                failures.append(error.__cause__.pgcode)
                raise

        with patch.object(self.db, "commit", side_effect=observe_commit):
            self.assertEqual(self.deliver(prepare=lambda: prepare_generic_log_delivery(candidate)),
                             ReceiptResult(ReceiptOutcome.UNAVAILABLE))
        self.assertEqual(failures, ["23503"])
        self.assert_empty()

    def test_uncertain_ack_after_real_successful_commit_replays_original_uuid(self):
        candidate = self.candidate()
        commit = self.db.commit

        def uncertain_commit():
            commit()
            self.db.connection.close()
            raise OperationalError("Public lost commit acknowledgment")

        with patch.object(self.db, "commit", side_effect=uncertain_commit):
            self.assertEqual(self.deliver(prepare=lambda: prepare_generic_log_delivery(candidate)),
                             ReceiptResult(ReceiptOutcome.UNAVAILABLE))
        self.assert_outputs(candidate)
        original = self.committed()
        self.assertEqual(self.deliver(), ReceiptResult(ReceiptOutcome.REPLAY, 201, candidate.response_body))
        self.assertEqual(self.committed(), original)

    def test_discarded_success_response_replays_without_repeating_outputs(self):
        first = self.deliver()
        self.assertEqual(first.outcome, ReceiptOutcome.COMMITTED)
        original = self.committed()
        self.assertEqual(self.deliver(), ReceiptResult(ReceiptOutcome.REPLAY, 201, first.response_body))
        self.assertEqual(self.committed(), original)

    def test_replay_after_soft_deletion_and_hard_pruning_keeps_original_uuid(self):
        first = self.deliver()
        self.assertEqual(first.outcome, ReceiptOutcome.COMMITTED)
        log = SecurityLog.objects.get()
        log.delete()
        self.assertFalse(SecurityLog.objects.exists())
        self.assertEqual(SecurityLog.all_objects.count(), 1)
        for hard in (False, True):
            if hard:
                log.delete(hard=True)
            original = self.committed()
            self.assertEqual(self.deliver(), ReceiptResult(ReceiptOutcome.REPLAY, 201, first.response_body))
            self.assertEqual(self.committed(), original)

    def test_registry_ownership_isolates_same_delivery_agent_hostname_and_payload_spoofing(self):
        spoofed_id = uuid4()
        self.raw_body = self.body(
            self.member(), organization_id=str(self.other_org.id), organization_uuid=str(self.other_org.id),
            agent_id=str(uuid4()), agent_uuid=str(uuid4()), delivery_id=str(uuid4()),
            id=str(spoofed_id), log_id=str(spoofed_id), created_at="untrusted", updated_at="untrusted",
        )
        candidates = [self.candidate(organization_uuid=org.id) for org in (self.organization, self.other_org)]
        for candidate in candidates:
            self.assertEqual(self.deliver(
                organization_uuid=candidate.log.organization_id,
                prepare=lambda: prepare_generic_log_delivery(candidate),
            ), ReceiptResult(ReceiptOutcome.COMMITTED, 201, candidate.response_body))
        original = self.committed()
        receipts, logs, servers = original
        self.assertEqual(tuple(map(len, original)), (2, 2, 2))
        self.assertEqual({row[0] for row in receipts}, {self.organization.id, self.other_org.id})
        self.assertEqual({row["organization_id"] for row in servers},
                         {self.organization.id, self.other_org.id})
        self.assertNotIn(spoofed_id, {row["id"] for row in logs})
        for candidate in candidates:
            saved = next(row for row in logs if row["id"] == candidate.log.id)
            self.assertEqual(saved, {field.attname: getattr(candidate.log, field.attname)
                                     for field in SecurityLog._meta.concrete_fields})
            self.assertEqual(self.deliver(organization_uuid=candidate.log.organization_id),
                             ReceiptResult(ReceiptOutcome.REPLAY, 201, candidate.response_body))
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
            self.raw_body = self.body(self.member(), host="alias-new")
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
                log = self.candidate().log
                log.save(force_insert=True)
                enqueue.assert_called_once_with(log, allow_sync=True)
            self.assertEqual(signals, [SecurityLog, SecurityLog])
        finally:
            pre_save.disconnect(observe_signal, sender=SecurityLog)
            post_save.disconnect(observe_signal, sender=SecurityLog)

    def test_callback_returns_actual_count_only_after_all_writes_and_propagates_errors(self):
        candidate = self.candidate()
        plan = prepare_generic_log_delivery(candidate)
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
                self.raw_body = self.body(self.member(), host=host)
                self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)
        self.assertEqual(SecurityLog.objects.count(), 5)
        self.assertFalse(ServerAlias.objects.exists())


@skipUnless(connection.vendor == "postgresql", "Requires PostgreSQL transactions")
@override_settings(TIME_ZONE="UTC", ENABLE_GEO_LOOKUP=True)
class NginxGenericPersistenceTests(_GenericPersistenceContract, TransactionTestCase):
    source = "nginx"
    member = staticmethod(nginx)


@skipUnless(connection.vendor == "postgresql", "Requires PostgreSQL transactions")
@override_settings(TIME_ZONE="UTC", ENABLE_GEO_LOOKUP=True)
class HAProxyGenericPersistenceTests(_GenericPersistenceContract, TransactionTestCase):
    source = "haproxy"
    member = staticmethod(haproxy)


@skipUnless(connection.vendor == "postgresql", "Requires PostgreSQL transactions")
@override_settings(TIME_ZONE="UTC", ENABLE_GEO_LOOKUP=True)
class CrowdSecGenericPersistenceTests(_GenericPersistenceContract, TransactionTestCase):
    source = "crowdsec"
    member = staticmethod(decision)


@skipUnless(connection.vendor == "postgresql", "Requires PostgreSQL transactions")
@override_settings(TIME_ZONE="UTC", ENABLE_GEO_LOOKUP=True)
class Fail2banGenericPersistenceTests(_GenericPersistenceContract, TransactionTestCase):
    source = "fail2ban"
    member = staticmethod(fail2ban)

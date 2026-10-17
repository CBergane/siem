"""Receipt transactions against disposable PostgreSQL and an isolated output table."""
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from threading import Barrier, Event
from time import monotonic, sleep
from unittest import skipUnless
from unittest.mock import Mock, PropertyMock, patch
from uuid import UUID, uuid4

from psycopg2 import InterfaceError as NativeInterfaceError, OperationalError as NativeOperationalError

from django.db import DatabaseError, OperationalError, connection, connections, transaction
from django.test import TransactionTestCase

from apps.ingest.receipt_service import (
    PreparedDelivery, ReceiptOutcome, ReceiptResult, deliver,
)


@skipUnless(connection.vendor == "postgresql", "Requires PostgreSQL transactions")
class ReceiptServiceTests(TransactionTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with connection.cursor() as cursor:
            cursor.execute("""
                CREATE TABLE receipt_test_output (
                    id uuid PRIMARY KEY, organization_uuid uuid NOT NULL,
                    agent_uuid uuid NOT NULL, delivery_uuid uuid NOT NULL,
                    payload bytea NOT NULL
                )
            """)

    @classmethod
    def tearDownClass(cls):
        try:
            with connection.cursor() as cursor:
                cursor.execute("DROP TABLE receipt_test_output")
        finally:
            super().tearDownClass()

    def setUp(self):
        self.db = connections["default"]
        with self.db.cursor() as cursor:
            cursor.execute("TRUNCATE receipt_test_output")
        self.organization_uuid = uuid4()
        self.agent_uuid = uuid4()
        self.delivery_uuid = uuid4()
        self.raw_body = b'{"message": "public fixture"}'
        self.path = "/api/v1/ingest/nginx/"

    @contextmanager
    def observer(self):
        db = self.db.copy()
        try:
            yield db
        finally:
            db.close()

    def committed(self):
        with self.observer() as db, db.cursor() as cursor:
            cursor.execute("""
                SELECT organization_uuid, agent_uuid, delivery_uuid, method,
                       canonical_path, body_sha256, http_status, response_body
                FROM ingest_ingestreceipt ORDER BY id
            """)
            receipts = [(*row[:5], bytes(row[5]), row[6], bytes(row[7]))
                        for row in cursor.fetchall()]
            cursor.execute("""
                SELECT organization_uuid, agent_uuid, delivery_uuid, payload
                FROM receipt_test_output ORDER BY id
            """)
            outputs = [(*row[:3], bytes(row[3])) for row in cursor.fetchall()]
            return receipts, outputs

    def response(self, **changes):
        return json.dumps({
            "delivery_id": str(self.delivery_uuid), "result": "accepted",
            "accepted_count": 1, "rejected": [], **changes,
        }, ensure_ascii=False, indent=2).encode("utf-8") + b"\n"

    def write_output(self, *, using):
        with connections[using].cursor() as cursor:
            cursor.execute("""
                INSERT INTO receipt_test_output
                    (id, organization_uuid, agent_uuid, delivery_uuid, payload)
                VALUES (%s, %s, %s, %s, %s)
            """, [uuid4(), self.organization_uuid, self.agent_uuid,
                  self.delivery_uuid, self.raw_body])
        return 1

    def prepare(self):
        return PreparedDelivery(202, self.response(), self.write_output)

    def deliver(self, **changes):
        return deliver(**{
            "organization_uuid": self.organization_uuid,
            "agent_uuid": self.agent_uuid,
            "delivery_uuid": self.delivery_uuid,
            "method": "POST", "canonical_path": self.path,
            "raw_body": self.raw_body, "prepare": self.prepare, **changes,
        })

    def assert_unavailable(self, result):
        self.assertEqual(result, ReceiptResult(ReceiptOutcome.UNAVAILABLE))

    def test_first_delivery_commits_receipt_and_output_before_success(self):
        commit = self.db.commit

        def observe_commit():
            self.assertEqual(self.committed(), ([], []))
            commit()

        with patch.object(self.db, "commit", side_effect=observe_commit):
            result = self.deliver()
        self.assertEqual(result, ReceiptResult(ReceiptOutcome.COMMITTED, 202, self.response()))
        receipts, outputs = self.committed()
        self.assertEqual(receipts, [(
            self.organization_uuid, self.agent_uuid, self.delivery_uuid, "POST",
            self.path, hashlib.sha256(self.raw_body).digest(), 202, self.response(),
        )])
        self.assertEqual(outputs, [(
            self.organization_uuid, self.agent_uuid, self.delivery_uuid, self.raw_body,
        )])

    def test_identical_retry_bypasses_preparation_and_preserves_exact_bytes(self):
        body = self.response(extra="åäö ☃", accepted_count=1)
        first = self.deliver(prepare=lambda: PreparedDelivery(202, body, self.write_output))
        original = self.committed()
        prepare = Mock(side_effect=AssertionError("Retry must not parse"))
        retry = self.deliver(prepare=prepare)
        self.assertEqual(first.response_body, body)
        self.assertEqual(retry, ReceiptResult(ReceiptOutcome.REPLAY, 202, body))
        prepare.assert_not_called()
        self.assertEqual(self.committed(), original)

    def test_changed_payload_or_route_conflicts_without_writes_or_preparation(self):
        self.deliver()
        original = self.committed()
        prepare = Mock(side_effect=AssertionError("Conflict must not parse"))
        for changes in ({"raw_body": self.raw_body + b" "},
                        {"canonical_path": "/api/v1/ingest/haproxy/"}):
            with self.subTest(changes=changes):
                self.assertEqual(self.deliver(prepare=prepare, **changes),
                                 ReceiptResult(ReceiptOutcome.CONFLICT))
                self.assertEqual(self.committed(), original)
        prepare.assert_not_called()

    def test_tenant_and_agent_scopes_are_independent(self):
        identities = [(self.organization_uuid, self.agent_uuid),
                      (self.organization_uuid, uuid4()), (uuid4(), self.agent_uuid)]
        for organization, agent in identities:
            self.organization_uuid, self.agent_uuid = organization, agent
            self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)
        receipts, outputs = self.committed()
        self.assertEqual({row[:2] for row in receipts}, set(identities))
        self.assertEqual({row[:2] for row in outputs}, set(identities))

    def test_all_routes_keep_their_status_conventions(self):
        for route in ("haproxy/", "nginx/", "crowdsec/", "fail2ban/", "log/",
                      "inventory/services/", "inventory/"):
            with self.subTest(route=route):
                self.delivery_uuid = uuid4()
                status = 201 if route == "log/" else 202
                body = self.response(log_id=str(uuid4())) if status == 201 else self.response()
                result = self.deliver(
                    canonical_path="/api/v1/ingest/" + route,
                    prepare=lambda: PreparedDelivery(status, body, self.write_output),
                )
                self.assertEqual(result, ReceiptResult(ReceiptOutcome.COMMITTED, status, body))
        receipts, outputs = self.committed()
        self.assertEqual(len(receipts), 7)
        self.assertEqual(len(outputs), 7)

    def test_output_failure_rolls_back_receipt_and_partial_outputs(self):
        def fail(*, using):
            self.write_output(using=using)
            raise RuntimeError("public fixture output failure")

        self.assert_unavailable(self.deliver(
            prepare=lambda: PreparedDelivery(202, self.response(), fail),
        ))
        self.assertEqual(self.committed(), ([], []))
        self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)

    def test_receipt_insert_integrity_failure_prevents_output_writes(self):
        persist = Mock(wraps=self.write_output)

        def corrupt(execute, sql, params, many, context):
            if "INSERT INTO" in sql and "ingest_ingestreceipt" in sql:
                params = [*params[:5], b"bad hash", *params[6:]]
            return execute(sql, params, many, context)

        with self.db.execute_wrapper(corrupt):
            self.assert_unavailable(self.deliver(
                prepare=lambda: PreparedDelivery(202, self.response(), persist),
            ))
        persist.assert_not_called()
        self.assertEqual(self.committed(), ([], []))

    def test_eight_independent_connections_have_one_writer_and_one_response(self):
        barrier = Barrier(8)
        writers = []

        def contend(_):
            db = connections["default"]
            try:
                with db.cursor() as cursor:
                    cursor.execute("SELECT pg_backend_pid()")
                    pid = cursor.fetchone()[0]

                def persist(*, using):
                    writers.append(pid)
                    return self.write_output(using=using)

                def prepare():
                    barrier.wait(timeout=10)
                    return PreparedDelivery(202, self.response(candidate=pid), persist)

                return pid, self.deliver(prepare=prepare)
            finally:
                db.close()

        with ThreadPoolExecutor(max_workers=8) as workers:
            results = list(workers.map(contend, range(8)))
        self.assertEqual(len({pid for pid, _ in results}), 8)
        outcomes = [result.outcome for _, result in results]
        self.assertEqual(outcomes.count(ReceiptOutcome.COMMITTED), 1)
        self.assertEqual(outcomes.count(ReceiptOutcome.REPLAY), 7)
        self.assertEqual(len(writers), 1)
        self.assertEqual({result.response_body for _, result in results},
                         {self.response(candidate=writers[0])})
        receipts, outputs = self.committed()
        self.assertEqual(len(receipts), 1)
        self.assertEqual(len(outputs), 1)

    def test_concurrent_changed_fingerprints_have_one_conflict_and_one_writer(self):
        barrier = Barrier(2)

        def contend(body):
            try:
                def prepare():
                    barrier.wait(timeout=10)
                    return self.prepare()

                return self.deliver(raw_body=body, prepare=prepare)
            finally:
                connections["default"].close()

        with ThreadPoolExecutor(max_workers=2) as workers:
            results = list(workers.map(contend, [self.raw_body, self.raw_body + b" "]))
        self.assertCountEqual([r.outcome for r in results],
                              [ReceiptOutcome.COMMITTED, ReceiptOutcome.CONFLICT])
        receipts, outputs = self.committed()
        self.assertEqual(len(receipts), 1)
        self.assertEqual(len(outputs), 1)

    def wait_for_lock(self, pid):
        deadline = monotonic() + 1
        with self.observer() as db, db.cursor() as cursor:
            while monotonic() < deadline:
                cursor.execute("SELECT wait_event_type FROM pg_stat_activity WHERE pid = %s", [pid])
                if cursor.fetchone() == ("Lock",):
                    return
                sleep(0.01)
        self.fail("Contender never waited on the receipt unique index")

    def test_waiting_contender_wins_when_first_writer_rolls_back(self):
        writer_entered, contender_entered, release = Event(), Event(), Event()
        waiter_pids = []

        def writer():
            try:
                def persist(*, using):
                    self.write_output(using=using)
                    writer_entered.set()
                    if not release.wait(timeout=10):
                        raise RuntimeError("Fixture did not release writer")
                    raise RuntimeError("Rollback first writer")

                return self.deliver(prepare=lambda: PreparedDelivery(202, self.response(), persist))
            finally:
                connections["default"].close()

        def contender():
            db = connections["default"]

            def observe(execute, sql, params, many, context):
                if "INSERT INTO" in sql and "ingest_ingestreceipt" in sql:
                    waiter_pids.append(db.connection.get_backend_pid())
                    contender_entered.set()
                return execute(sql, params, many, context)

            try:
                with db.execute_wrapper(observe):
                    return self.deliver()
            finally:
                db.close()

        with ThreadPoolExecutor(max_workers=2) as workers:
            first = workers.submit(writer)
            try:
                self.assertTrue(writer_entered.wait(timeout=5))
                second = workers.submit(contender)
                self.assertTrue(contender_entered.wait(timeout=5))
                self.wait_for_lock(waiter_pids[0])
                self.assertEqual(self.committed(), ([], []))
            finally:
                release.set()
            self.assert_unavailable(first.result(timeout=10))
            self.assertEqual(second.result(timeout=10).outcome, ReceiptOutcome.COMMITTED)
        receipts, outputs = self.committed()
        self.assertEqual(len(receipts), 1)
        self.assertEqual(len(outputs), 1)

    def test_preparation_rejection_rechecks_a_racing_committed_receipt(self):
        prepared, release = Event(), Event()

        def contender():
            try:
                def reject():
                    prepared.set()
                    if not release.wait(timeout=10):
                        raise RuntimeError("Fixture did not release preparation")
                    raise ValueError("Parser behavior changed")

                return self.deliver(prepare=reject)
            finally:
                connections["default"].close()

        with ThreadPoolExecutor(max_workers=1) as worker:
            pending = worker.submit(contender)
            try:
                self.assertTrue(prepared.wait(timeout=5))
                self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)
            finally:
                release.set()
            self.assertEqual(pending.result(timeout=10),
                             ReceiptResult(ReceiptOutcome.REPLAY, 202, self.response()))
        self.assertEqual(len(self.committed()[1]), 1)

    def test_lost_acknowledgment_retry_returns_committed_response(self):
        self.deliver()  # Simulate the caller losing this acknowledged result.
        original = self.committed()
        self.assertEqual(self.deliver(), ReceiptResult(ReceiptOutcome.REPLAY, 202, self.response()))
        self.assertEqual(self.committed(), original)

    def test_commit_failure_before_commit_rolls_back_both_then_retry_wins(self):
        with patch.object(self.db, "commit", side_effect=OperationalError("public commit failure")):
            self.assert_unavailable(self.deliver())
        self.assertEqual(self.committed(), ([], []))
        self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)
        self.assertEqual(len(self.committed()[1]), 1)

    def test_uncertain_ack_after_real_commit_is_unavailable_then_replays(self):
        commit = self.db.commit

        def commit_then_disconnect():
            commit()
            self.db.connection.close()
            raise OperationalError("public uncertain commit")

        with patch.object(self.db, "commit", side_effect=commit_then_disconnect):
            self.assert_unavailable(self.deliver())
        receipts, outputs = self.committed()
        self.assertEqual(len(receipts), 1)
        self.assertEqual(len(outputs), 1)
        self.assertEqual(self.deliver(), ReceiptResult(ReceiptOutcome.REPLAY, 202, self.response()))
        self.assertEqual(self.committed(), (receipts, outputs))

    def test_retry_commit_uncertainty_does_not_return_success_or_modify_data(self):
        self.deliver()
        original = self.committed()
        with patch.object(self.db, "commit", side_effect=OperationalError("public retry failure")):
            self.assert_unavailable(self.deliver())
        self.assertEqual(self.committed(), original)

    def test_connection_refused_is_unavailable_without_preparation(self):
        prepare = Mock()
        self.db.close()
        with patch.dict(self.db.settings_dict, PORT="1", HOST="127.0.0.1"):
            self.assert_unavailable(self.deliver(prepare=prepare))
        prepare.assert_not_called()
        self.assertEqual(self.committed(), ([], []))

    def test_connection_loss_during_outputs_rolls_back_receipt_and_outputs(self):
        def terminate(*, using):
            self.write_output(using=using)
            with self.observer() as db, db.cursor() as cursor:
                cursor.execute("SELECT pg_terminate_backend(%s)",
                               [connections[using].connection.get_backend_pid()])
            return 1

        self.assert_unavailable(self.deliver(
            prepare=lambda: PreparedDelivery(202, self.response(), terminate),
        ))
        self.assertEqual(self.committed(), ([], []))
        self.db.close()
        self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)

    def test_lock_timeout_is_closed_without_preparing_outputs(self):
        entered, release = Event(), Event()

        def writer():
            try:
                def persist(*, using):
                    self.write_output(using=using)
                    entered.set()
                    if not release.wait(timeout=10):
                        raise RuntimeError("Fixture did not release writer")
                    return 1

                return self.deliver(prepare=lambda: PreparedDelivery(202, self.response(), persist))
            finally:
                connections["default"].close()

        with ThreadPoolExecutor(max_workers=1) as worker:
            pending = worker.submit(writer)
            try:
                self.assertTrue(entered.wait(timeout=5))
                persist = Mock(wraps=self.write_output)
                self.assert_unavailable(self.deliver(
                    prepare=lambda: PreparedDelivery(202, self.response(), persist),
                ))
                persist.assert_not_called()
                self.assertEqual(self.committed(), ([], []))
            finally:
                release.set()
            self.assertEqual(pending.result(timeout=10).outcome, ReceiptOutcome.COMMITTED)
        self.assertEqual(len(self.committed()[1]), 1)

    def test_statement_timeout_rolls_back_and_settings_are_local(self):
        with self.db.cursor() as cursor:
            cursor.execute("SHOW statement_timeout")
            original = cursor.fetchone()[0]

        def persist(*, using):
            self.write_output(using=using)
            with connections[using].cursor() as cursor:
                cursor.execute("SELECT pg_sleep(11)")
            return 1

        self.assert_unavailable(self.deliver(
            prepare=lambda: PreparedDelivery(202, self.response(), persist),
        ))
        self.assertEqual(self.committed(), ([], []))
        with self.db.cursor() as cursor:
            cursor.execute("SHOW statement_timeout")
            self.assertEqual(cursor.fetchone()[0], original)

    def test_outer_atomic_and_manual_transaction_are_rejected_without_touching_work(self):
        with transaction.atomic():
            self.write_output(using="default")
            self.assert_unavailable(self.deliver())
            self.assertEqual(self.committed(), ([], []))
            transaction.set_rollback(True)
        self.db.set_autocommit(False)
        try:
            self.write_output(using="default")
            self.assert_unavailable(self.deliver())
            self.assertFalse(self.db.get_autocommit())
            self.assertEqual(self.committed(), ([], []))
        finally:
            self.db.rollback()
            self.db.set_autocommit(True)
        self.assertEqual(self.committed(), ([], []))

    def test_raw_begin_is_rejected_without_committing_or_rolling_back_caller_work(self):
        with self.db.cursor() as cursor:
            cursor.execute("BEGIN")
        try:
            self.write_output(using="default")
            self.assertTrue(self.db.get_autocommit())
            self.assert_unavailable(self.deliver())
            self.assertEqual(self.committed(), ([], []))
            with self.db.cursor() as cursor:
                cursor.execute("SELECT count(*) FROM receipt_test_output")
                self.assertEqual(cursor.fetchone()[0], 1)
        finally:
            with self.db.cursor() as cursor:
                cursor.execute("ROLLBACK")
        self.assertEqual(self.committed(), ([], []))

    def test_native_autocommit_disabled_is_rejected_without_changing_it(self):
        self.db.connection.autocommit = False
        try:
            self.assert_unavailable(self.deliver())
            self.assertFalse(self.db.connection.autocommit)
        finally:
            self.db.connection.rollback()
            self.db.connection.autocommit = True
        self.assertEqual(self.committed(), ([], []))

    def test_silent_rollback_or_commit_hook_or_count_mismatch_cannot_commit_receipt(self):
        callback = Mock()

        def rollback(*, using):
            self.write_output(using=using)
            transaction.set_rollback(True, using=using)
            return 1

        def hook(*, using):
            self.write_output(using=using)
            transaction.on_commit(callback, using=using)
            return 1

        def wrong_count(*, using):
            self.write_output(using=using)
            return 0

        def early_commit(*, using):
            self.write_output(using=using)
            connections[using].commit()
            return 1

        for persist in (rollback, hook, wrong_count, early_commit):
            with self.subTest(persist=persist.__name__):
                self.assert_unavailable(self.deliver(
                    prepare=lambda: PreparedDelivery(202, self.response(), persist),
                ))
                self.assertEqual(self.committed(), ([], []))
        callback.assert_not_called()

    def test_preparation_cannot_write_to_the_receipt_connection(self):
        def prepare():
            self.write_output(using="default")
            return self.prepare()

        self.assert_unavailable(self.deliver(prepare=prepare))
        self.assertEqual(self.committed(), ([], []))

    def test_unsupported_backend_or_alias_is_closed(self):
        with patch.object(self.db, "vendor", "sqlite"), self.assertNumQueries(0):
            self.assert_unavailable(self.deliver())
        self.assert_unavailable(self.deliver(using="receipt_missing_alias"))
        self.assertEqual(self.committed(), ([], []))

    def test_read_only_primary_is_closed_before_preparation(self):
        prepare = Mock()
        with self.db.cursor() as cursor:
            cursor.execute("SET default_transaction_read_only = on")
        try:
            self.assert_unavailable(self.deliver(prepare=prepare))
        finally:
            with self.db.cursor() as cursor:
                cursor.execute("SET default_transaction_read_only = off")
        prepare.assert_not_called()
        self.assertEqual(self.committed(), ([], []))

    def test_invalid_service_inputs_do_not_access_database(self):
        for changes in (
            {"organization_uuid": "untrusted-payload-id"}, {"agent_uuid": None},
            {"delivery_uuid": str(self.delivery_uuid)}, {"delivery_uuid": UUID(int=0)},
            {"method": "PUT"}, {"canonical_path": self.path + "?x=1"},
            {"raw_body": "not bytes"}, {"raw_body": b"x" * 1048577}, {"prepare": None},
        ):
            with self.subTest(fields=list(changes)), self.assertNumQueries(0):
                with self.assertRaisesMessage(ValueError, "Invalid receipt service input"):
                    self.deliver(**changes)
        self.assertEqual(self.committed(), ([], []))

    def test_invalid_terminal_outcomes_leave_no_receipt_or_outputs(self):
        persist = Mock(wraps=self.write_output)
        for status, body in (
            (400, self.response()), (201, self.response()), (True, self.response()),
            (202, b""), (202, b"x" * 65537), (202, b"\xff"), (202, b"not JSON"),
            (202, b"[]"), (202, self.response(delivery_id=str(uuid4()))),
            (202, self.response(accepted_count=True)),
            (202, self.response(accepted_count=0)), (202, self.response(result="partial")),
            (202, self.response(rejected=[{"index": 0, "code": "bad"},
                                          {"index": 0, "code": "bad"}], result="partial")),
        ):
            with self.subTest(status=status, size=len(body)):
                self.assertEqual(self.deliver(
                    prepare=lambda: PreparedDelivery(status, body, persist),
                ), ReceiptResult(ReceiptOutcome.REJECTED))
                self.assertEqual(self.committed(), ([], []))
        persist.assert_not_called()

    def test_generic_acknowledgment_requires_canonical_string_log_id(self):
        persist = Mock(wraps=self.write_output)
        for log_id in (None, 0, 42, 1.5, True, [], [str(uuid4())], {},
                       {"id": str(uuid4())}, "", "not-a-uuid",
                       "9BDF1688-8186-4FF6-88BF-EDDA46121502"):
            with self.subTest(log_id=log_id):
                body = self.response(log_id=log_id)
                self.assertEqual(self.deliver(
                    canonical_path="/api/v1/ingest/log/",
                    prepare=lambda: PreparedDelivery(201, body, persist),
                ), ReceiptResult(ReceiptOutcome.REJECTED))
                self.assertEqual(self.committed(), ([], []))
                persist.assert_not_called()

    def test_nonstandard_json_constants_are_rejected_without_persistence(self):
        persist = Mock(wraps=self.write_output)
        for path, status in ((self.path, 202), ("/api/v1/ingest/log/", 201)):
            for constant in (float("nan"), float("inf"), float("-inf")):
                with self.subTest(path=path, constant=constant):
                    self.delivery_uuid = uuid4()
                    body = self.response(log_id=str(uuid4()), extra={"values": [constant]})
                    self.assertEqual(self.deliver(
                        canonical_path=path,
                        prepare=lambda: PreparedDelivery(status, body, persist),
                    ), ReceiptResult(ReceiptOutcome.REJECTED))
                    self.assertEqual(self.committed(), ([], []))
                    persist.assert_not_called()

    def test_json_constant_names_in_strings_are_preserved(self):
        body = self.response(extra=["NaN", "Infinity", "-Infinity"])
        self.assertEqual(self.deliver(
            prepare=lambda: PreparedDelivery(202, body, self.write_output),
        ), ReceiptResult(ReceiptOutcome.COMMITTED, 202, body))
        self.assertEqual(self.deliver(), ReceiptResult(ReceiptOutcome.REPLAY, 202, body))
        receipts, outputs = self.committed()
        self.assertEqual(receipts[0][-1], body)
        self.assertEqual(len(outputs), 1)

    def test_partial_and_fully_rejected_batches_are_durable_terminal_outcomes(self):
        for accepted in (1, 0):
            with self.subTest(accepted=accepted):
                self.delivery_uuid = uuid4()
                body = self.response(
                    accepted_count=accepted, result="partial" if accepted else "rejected",
                    rejected=[{"index": accepted, "code": "parse_error"}],
                )
                persist = self.write_output if accepted else lambda **kwargs: 0
                self.assertEqual(self.deliver(
                    prepare=lambda: PreparedDelivery(202, body, persist),
                ), ReceiptResult(ReceiptOutcome.COMMITTED, 202, body))
                self.assertEqual(self.deliver(), ReceiptResult(ReceiptOutcome.REPLAY, 202, body))
        receipts, outputs = self.committed()
        self.assertEqual(len(receipts), 2)
        self.assertEqual(len(outputs), 1)

    def test_swallowed_database_error_cannot_commit_or_report_success(self):
        rollback_flags = []

        def persist(*, using):
            self.write_output(using=using)
            try:
                with connections[using].cursor() as cursor:
                    cursor.execute("SELECT 1 / 0")
            except DatabaseError:
                pass
            rollback_flags.append(connections[using].needs_rollback)
            return 1

        self.assert_unavailable(self.deliver(
            prepare=lambda: PreparedDelivery(202, self.response(), persist),
        ))
        self.assertEqual(rollback_flags, [False])
        self.assertEqual(self.committed(), ([], []))
        self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)
        self.assertEqual(len(self.committed()[1]), 1)

    def test_missing_receipt_after_real_conflict_is_closed_without_output_writes(self):
        self.assertEqual(self.deliver().outcome, ReceiptOutcome.COMMITTED)
        original = self.committed()
        persist = Mock(wraps=self.write_output)
        lookups = []

        def hide(execute, sql, params, many, context):
            if "SELECT method, canonical_path" in sql:
                lookups.append(sql)
                sql += " AND FALSE"
            return execute(sql, params, many, context)

        with self.db.execute_wrapper(hide):
            self.assert_unavailable(self.deliver(
                prepare=lambda: PreparedDelivery(202, self.response(), persist),
            ))
        self.assertEqual(len(lookups), 2)
        persist.assert_not_called()
        self.assertEqual(self.committed(), original)

    def test_native_inspection_errors_are_bounded_before_preparation(self):
        driver = self.db.connection
        prepare = Mock()
        for error_type in (NativeInterfaceError, NativeOperationalError):
            for attribute in ("autocommit", "info"):
                with self.subTest(error=error_type.__name__, attribute=attribute):
                    broken_driver = Mock(wraps=driver, autocommit=driver.autocommit, info=driver.info)
                    setattr(type(broken_driver), attribute, PropertyMock(
                        side_effect=error_type("public native inspection failure"),
                    ))
                    with patch.object(self.db, "connection", broken_driver):
                        self.assert_unavailable(self.deliver(prepare=prepare))
                    self.assertEqual(self.committed(), ([], []))
        prepare.assert_not_called()

    def test_read_committed_and_durability_are_explicit_and_local(self):
        with self.db.cursor() as cursor:
            cursor.execute("SET default_transaction_isolation = 'repeatable read'")
            cursor.execute("SET synchronous_commit = 'off'")

        def persist(*, using):
            with connections[using].cursor() as cursor:
                cursor.execute("SHOW transaction_isolation")
                self.assertEqual(cursor.fetchone()[0], "read committed")
                cursor.execute("SHOW synchronous_commit")
                self.assertEqual(cursor.fetchone()[0], "on")
                cursor.execute("SHOW lock_timeout")
                self.assertEqual(cursor.fetchone()[0], "2s")
            return self.write_output(using=using)

        try:
            self.assertEqual(self.deliver(
                prepare=lambda: PreparedDelivery(202, self.response(), persist),
            ).outcome, ReceiptOutcome.COMMITTED)
            self.assertEqual(len(self.committed()[0]), 1)
            with self.db.cursor() as cursor:
                cursor.execute("SHOW transaction_isolation")
                self.assertEqual(cursor.fetchone()[0], "repeatable read")
                cursor.execute("SHOW synchronous_commit")
                self.assertEqual(cursor.fetchone()[0], "off")
        finally:
            with self.db.cursor() as cursor:
                cursor.execute("SET default_transaction_isolation = 'read committed'")
                cursor.execute("SET synchronous_commit = 'on'")

    def test_payload_identity_fields_cannot_select_receipt_scope(self):
        body = json.dumps({
            "organization_uuid": str(uuid4()), "agent_uuid": str(uuid4()),
            "delivery_uuid": str(uuid4()),
        }).encode()
        self.assertEqual(self.deliver(raw_body=body).outcome, ReceiptOutcome.COMMITTED)
        receipts, _ = self.committed()
        self.assertEqual(receipts[0][:3],
                         (self.organization_uuid, self.agent_uuid, self.delivery_uuid))

    def test_maximum_response_size_is_preserved_exactly(self):
        body = self.response()
        body += b" " * (65536 - len(body))
        self.assertEqual(self.deliver(
            prepare=lambda: PreparedDelivery(202, body, self.write_output),
        ), ReceiptResult(ReceiptOutcome.COMMITTED, 202, body))
        self.assertEqual(self.deliver(), ReceiptResult(ReceiptOutcome.REPLAY, 202, body))
        self.assertEqual(self.committed()[0][0][-1], body)

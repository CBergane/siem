"""Standalone admission against disposable PostgreSQL, never HTTP ingestion."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from threading import Barrier, Event
from time import monotonic, sleep
from unittest import skipUnless
from unittest.mock import Mock, PropertyMock, patch
from uuid import uuid4

from psycopg2 import InterfaceError as NativeInterfaceError, OperationalError as NativeOperationalError

from django.db import OperationalError, connection, connections, transaction
from django.test import TransactionTestCase

from apps.ingest.hmac_v2 import sign_v2, verify_v2
from apps.ingest.models import IngestNonce
from apps.ingest.nonce_reservation import ClockBounds, ReservationResult, reserve_nonce


class IsolatedReadiness:
    """Test evidence only; deliberately makes no production readiness claim."""

    def __init__(self, sample):
        self.bounds = ClockBounds(sample - timedelta(seconds=5), sample + timedelta(seconds=5))

    def clock_bounds(self, *, using):
        return self.bounds


@skipUnless(connection.vendor == "postgresql", "Requires PostgreSQL transactions and clock")
class NonceReservationTests(TransactionTestCase):
    def setUp(self):
        self.db = connections["default"]
        with self.db.cursor() as cursor:
            cursor.execute("SELECT clock_timestamp()")
            self.now = cursor.fetchone()[0]
        self.organization_uuid = uuid4()
        self.agent_uuid = uuid4()
        self.nonce = bytes(range(32))
        self.timestamp = int(self.now.timestamp())
        self.readiness = IsolatedReadiness(self.now)

    def reserve(self, **changes):
        return reserve_nonce(**{
            "organization_uuid": self.organization_uuid,
            "agent_uuid": self.agent_uuid,
            "nonce": self.nonce,
            "signed_timestamp": self.timestamp,
            "readiness": self.readiness,
            **changes,
        })

    @contextmanager
    def observer(self):
        db = self.db.copy()
        try:
            yield db
        finally:
            db.close()

    def committed_rows(self):
        with self.observer() as db, db.cursor() as cursor:
            cursor.execute(
                "SELECT id, organization_uuid, agent_uuid, nonce, admitted_at, expires_at "
                "FROM ingest_ingestnonce ORDER BY id"
            )
            return cursor.fetchall()

    @contextmanager
    def primary_samples(self, *samples):
        """Freeze only SQL clock input; PostgreSQL still executes real admission."""
        samples = iter(samples)

        def freeze(execute, sql, params, many, context):
            if "clock_timestamp()" in sql:
                sql = sql.replace("clock_timestamp()", "%s::timestamptz")
                params = [next(samples), *params]
            return execute(sql, params, many, context)

        with self.db.execute_wrapper(freeze):
            yield

    def test_first_reservation_is_committed_with_exact_retention(self):
        self.assertEqual(self.reserve(), ReservationResult.RESERVED)
        rows = self.committed_rows()
        self.assertEqual(len(rows), 1)
        _, organization, agent, nonce, admitted, expires = rows[0]
        self.assertEqual((organization, agent, bytes(nonce)),
                         (self.organization_uuid, self.agent_uuid, self.nonce))
        self.assertGreaterEqual(admitted, self.now)
        self.assertEqual(expires - admitted, timedelta(seconds=660))
        self.assertTrue(self.db.get_autocommit())

    def test_repeated_nonce_is_replay_without_renewal(self):
        self.assertEqual(self.reserve(), ReservationResult.RESERVED)
        original = self.committed_rows()
        self.assertEqual(self.reserve(), ReservationResult.REPLAY)
        self.assertEqual(self.committed_rows(), original)

    def test_expired_retained_row_still_conflicts(self):
        admitted = self.now - timedelta(days=1)
        IngestNonce.objects.create(
            organization_uuid=self.organization_uuid, agent_uuid=self.agent_uuid,
            nonce=self.nonce, admitted_at=admitted, expires_at=admitted + timedelta(seconds=660),
        )
        original = self.committed_rows()
        self.assertEqual(self.reserve(), ReservationResult.REPLAY)
        self.assertEqual(self.committed_rows(), original)

    def test_eight_independent_connections_have_exactly_one_winner(self):
        barrier = Barrier(8)

        def contend(_):
            db = connections["default"]
            try:
                with db.cursor() as cursor:
                    cursor.execute("SELECT pg_backend_pid()")
                    pid = cursor.fetchone()[0]
                barrier.wait(timeout=10)
                return pid, self.reserve()
            finally:
                db.close()

        with ThreadPoolExecutor(max_workers=8) as workers:
            outcomes = list(workers.map(contend, range(8)))
        self.assertEqual(len({pid for pid, _ in outcomes}), 8)
        results = [result for _, result in outcomes]
        self.assertEqual(results.count(ReservationResult.RESERVED), 1)
        self.assertEqual(results.count(ReservationResult.REPLAY), 7)
        self.assertEqual(len(self.committed_rows()), 1)

    def reserve_after_conflict_rollback(self, *, post_sample=None):
        entered = Event()
        waiter_pids = []

        def waiting_attempt():
            db = connections["default"]
            readiness = self.readiness
            if post_sample is not None:
                readiness = Mock(clock_bounds=Mock(side_effect=[
                    self.readiness.bounds, IsolatedReadiness(post_sample).bounds,
                ]))

            def observe_wait(execute, sql, params, many, context):
                if "INSERT INTO" in sql:
                    waiter_pids.append(db.connection.get_backend_pid())
                    entered.set()
                elif post_sample is not None and "clock_timestamp()" in sql:
                    sql = sql.replace("clock_timestamp()", "%s::timestamptz")
                    params = [post_sample, *params]
                return execute(sql, params, many, context)

            try:
                with db.execute_wrapper(observe_wait):
                    return self.reserve(readiness=readiness)
            finally:
                db.close()

        with ThreadPoolExecutor(max_workers=1) as workers:
            with transaction.atomic():
                IngestNonce.objects.create(
                    organization_uuid=self.organization_uuid, agent_uuid=self.agent_uuid,
                    nonce=self.nonce, admitted_at=self.now,
                    expires_at=self.now + timedelta(seconds=660),
                )
                pending = workers.submit(waiting_attempt)
                self.assertTrue(entered.wait(timeout=5), "Contender did not start admission")
                deadline = monotonic() + 1
                with self.observer() as observer, observer.cursor() as cursor:
                    while monotonic() < deadline:
                        cursor.execute("SELECT wait_event_type FROM pg_stat_activity WHERE pid = %s", waiter_pids)
                        if cursor.fetchone() == ("Lock",):
                            break
                        sleep(0.01)
                    else:
                        self.fail("Contender did not wait on the uncommitted nonce")
                self.assertEqual(self.committed_rows(), [])
                transaction.set_rollback(True)
            return pending.result(timeout=10)

    def test_waiting_contender_can_reserve_after_first_transaction_rolls_back(self):
        self.assertEqual(self.reserve_after_conflict_rollback(), ReservationResult.RESERVED)
        self.assertEqual(len(self.committed_rows()), 1)
        self.assertEqual(self.reserve(), ReservationResult.REPLAY)

    def test_freshness_is_rechecked_after_unique_index_wait(self):
        self.assertEqual(self.reserve_after_conflict_rollback(
            post_sample=self.now + timedelta(seconds=301),
        ), ReservationResult.STALE)
        self.assertEqual(len(self.committed_rows()), 1)
        self.assertEqual(self.reserve(), ReservationResult.REPLAY)

    def test_agent_and_organization_scopes_are_independent(self):
        self.assertEqual(self.reserve(), ReservationResult.RESERVED)
        self.assertEqual(self.reserve(agent_uuid=uuid4()), ReservationResult.RESERVED)
        self.assertEqual(self.reserve(organization_uuid=uuid4()), ReservationResult.RESERVED)
        self.assertEqual(len(self.committed_rows()), 3)

    def test_resigning_across_all_routes_keys_and_secrets_cannot_reuse_nonce(self):
        first = True
        for route in ("haproxy/", "nginx/", "crowdsec/", "fail2ban/", "log/",
                      "inventory/services/", "inventory/"):
            for key, secret in (("frc_public_test_key_one", "public-test-secret-one"),
                                ("frc_public_test_key_two", "public-test-secret-two")):
                path = "/api/v1/ingest/" + route
                headers = (
                    ("X-HMAC-Version", "2"), ("X-Agent-Id", "test-agent"),
                    ("X-Timestamp", str(self.timestamp)), ("X-Nonce", self.nonce.hex()),
                    ("X-Delivery-Id", str(uuid4())), ("X-API-Key", key),
                )
                values = dict(secret=secret, method="POST", path=path, body=b"{}")
                signature = sign_v2(headers=headers, **values)
                self.assertTrue(verify_v2(
                    headers=headers + (("X-Signature", signature),), now=self.timestamp, **values,
                ))
                self.assertEqual(self.reserve(), ReservationResult.RESERVED if first else ReservationResult.REPLAY)
                first = False
        self.assertEqual(len(self.committed_rows()), 1)

    def test_whole_second_freshness_boundaries_and_extreme_timestamp(self):
        sample = datetime(2026, 10, 17, 12, 0, 0, 999999, tzinfo=timezone.utc)
        readiness = IsolatedReadiness(sample)
        for timestamp, expected in (
            (1792238099, ReservationResult.STALE),
            (1792238100, ReservationResult.RESERVED),
            (1792238400, ReservationResult.RESERVED),
            (1792238700, ReservationResult.RESERVED),
            (1792238701, ReservationResult.STALE),
            (2**63 - 1, ReservationResult.STALE),
        ):
            with self.subTest(timestamp=timestamp):
                nonce = uuid4().bytes * 2
                with self.primary_samples(sample, sample):
                    self.assertEqual(self.reserve(
                        nonce=nonce, signed_timestamp=timestamp, readiness=readiness,
                    ), expected)
                rows = self.committed_rows()
                matching = [row for row in rows if bytes(row[3]) == nonce]
                self.assertEqual(len(matching), int(expected == ReservationResult.RESERVED))
                if matching:
                    self.assertEqual(matching[0][4], sample)
        self.assertEqual(len(self.committed_rows()), 3)

    def test_admission_rechecks_time_instead_of_using_preliminary_verifier_time(self):
        later = self.now + timedelta(seconds=301)
        with self.primary_samples(later):
            self.assertEqual(self.reserve(readiness=IsolatedReadiness(later)), ReservationResult.STALE)
        self.assertEqual(self.committed_rows(), [])

    def test_stale_after_commit_stays_spent(self):
        later = self.now + timedelta(seconds=301)
        readiness = Mock(clock_bounds=Mock(side_effect=[
            self.readiness.bounds, IsolatedReadiness(later).bounds,
        ]))
        with self.primary_samples(self.now, later):
            self.assertEqual(self.reserve(readiness=readiness), ReservationResult.STALE)
        self.assertEqual(len(self.committed_rows()), 1)
        self.assertEqual(self.reserve(), ReservationResult.REPLAY)

    def test_post_commit_loss_of_clock_trust_stays_spent(self):
        readiness = Mock(clock_bounds=Mock(side_effect=[
            self.readiness.bounds, RuntimeError("untrusted fixture evidence"),
        ]))
        self.assertEqual(self.reserve(readiness=readiness), ReservationResult.UNAVAILABLE)
        self.assertEqual(len(self.committed_rows()), 1)
        self.assertEqual(self.reserve(), ReservationResult.REPLAY)

    def test_clock_step_in_admission_statement_is_unavailable_without_insert(self):
        with self.primary_samples(self.now + timedelta(seconds=31)):
            self.assertEqual(self.reserve(), ReservationResult.UNAVAILABLE)
        self.assertEqual(self.committed_rows(), [])

    def test_post_commit_clock_step_is_unavailable_and_stays_spent(self):
        with self.primary_samples(self.now, self.now - timedelta(seconds=31)):
            self.assertEqual(self.reserve(), ReservationResult.UNAVAILABLE)
        self.assertEqual(len(self.committed_rows()), 1)

    def test_missing_untrusted_or_malformed_readiness_is_closed(self):
        for readiness in (
            None,
            Mock(clock_bounds=Mock(side_effect=RuntimeError("untrusted"))),
            Mock(clock_bounds=Mock(return_value=None)),
            Mock(clock_bounds=Mock(return_value=ClockBounds(self.now, self.now - timedelta(seconds=1)))),
            Mock(clock_bounds=Mock(return_value=ClockBounds(self.now.replace(tzinfo=None), self.now))),
            Mock(clock_bounds=Mock(return_value=ClockBounds(self.now, self.now + timedelta(seconds=61)))),
        ):
            with self.subTest(readiness=readiness), self.assertNumQueries(0):
                self.assertEqual(self.reserve(readiness=readiness), ReservationResult.UNAVAILABLE)
        self.assertEqual(self.committed_rows(), [])

    def test_expired_clock_evidence_is_unavailable(self):
        self.assertEqual(self.reserve(readiness=IsolatedReadiness(
            self.now - timedelta(seconds=60),
        )), ReservationResult.UNAVAILABLE)
        self.assertEqual(self.committed_rows(), [])

    def test_nested_atomic_including_testcase_style_wrapper_is_prohibited(self):
        for testcase_style in (False, True):
            with self.subTest(testcase_style=testcase_style):
                block = transaction.atomic()
                block._from_testcase = testcase_style
                with block, self.assertNumQueries(0):
                    self.assertEqual(self.reserve(), ReservationResult.UNAVAILABLE)
        self.assertEqual(self.committed_rows(), [])

    def test_manual_transaction_is_prohibited(self):
        self.db.set_autocommit(False)
        try:
            with self.assertNumQueries(0):
                self.assertEqual(self.reserve(), ReservationResult.UNAVAILABLE)
        finally:
            self.db.rollback()
            self.db.set_autocommit(True)
        self.assertEqual(self.committed_rows(), [])

    def test_raw_begin_cannot_commit_or_rollback_callers_transaction(self):
        with self.db.cursor() as cursor:
            cursor.execute("BEGIN")
        try:
            caller_row = IngestNonce.objects.create(
                organization_uuid=self.organization_uuid, agent_uuid=self.agent_uuid,
                nonce=b"c" * 32, admitted_at=self.now,
                expires_at=self.now + timedelta(seconds=660),
            )
            self.assertTrue(self.db.get_autocommit())
            self.assertEqual(self.reserve(), ReservationResult.UNAVAILABLE)
            self.assertEqual(self.committed_rows(), [])
            self.assertTrue(IngestNonce.objects.filter(pk=caller_row.pk).exists())
        finally:
            with self.db.cursor() as cursor:
                cursor.execute("ROLLBACK")
        self.assertEqual(self.committed_rows(), [])

    def test_raw_driver_autocommit_disabled_is_prohibited_without_changing_it(self):
        self.db.connection.autocommit = False
        try:
            self.assertTrue(self.db.get_autocommit())
            self.assertEqual(self.reserve(), ReservationResult.UNAVAILABLE)
            self.assertFalse(self.db.connection.autocommit)
        finally:
            self.db.connection.rollback()
            self.db.connection.autocommit = True
        self.assertEqual(self.committed_rows(), [])

    def test_native_inspection_errors_leave_callers_transaction_untouched(self):
        driver = self.db.connection
        for error_type in (NativeInterfaceError, NativeOperationalError):
            for attribute in ("autocommit", "info"):
                with self.subTest(error_type=error_type.__name__, attribute=attribute):
                    with self.db.cursor() as cursor:
                        cursor.execute("BEGIN")
                    try:
                        caller_row = IngestNonce.objects.create(
                            organization_uuid=self.organization_uuid, agent_uuid=self.agent_uuid,
                            nonce=b"c" * 32, admitted_at=self.now,
                            expires_at=self.now + timedelta(seconds=660),
                        )
                        broken_driver = Mock(
                            wraps=driver, autocommit=driver.autocommit, info=driver.info,
                        )
                        setattr(type(broken_driver), attribute, PropertyMock(
                            side_effect=error_type("public fixture inspection failure"),
                        ))
                        with patch.object(self.db, "connection", broken_driver):
                            self.assertEqual(self.reserve(), ReservationResult.UNAVAILABLE)
                        self.assertEqual(self.committed_rows(), [])
                        self.assertEqual(list(IngestNonce.objects.values_list("pk", flat=True)), [caller_row.pk])
                    finally:
                        with self.db.cursor() as cursor:
                            cursor.execute("ROLLBACK")
                    self.assertEqual(self.committed_rows(), [])

    def test_unsupported_backend_is_closed(self):
        with patch.object(self.db, "vendor", "sqlite"), self.assertNumQueries(0):
            self.assertEqual(self.reserve(), ReservationResult.UNAVAILABLE)
        self.assertEqual(self.committed_rows(), [])

    def test_downstream_failure_cannot_undo_committed_nonce(self):
        self.assertEqual(self.reserve(), ReservationResult.RESERVED)
        with self.assertRaisesMessage(RuntimeError, "downstream failure"):
            with transaction.atomic(durable=True):
                IngestNonce.objects.create(
                    organization_uuid=self.organization_uuid, agent_uuid=self.agent_uuid,
                    nonce=b"x" * 32, admitted_at=self.now,
                    expires_at=self.now + timedelta(seconds=660),
                )
                raise RuntimeError("downstream failure")
        self.assertEqual(len(self.committed_rows()), 1)
        self.assertEqual(self.reserve(), ReservationResult.REPLAY)

    def test_failure_before_commit_rolls_back_and_allows_new_attempt(self):
        with patch.object(self.db, "commit", side_effect=OperationalError("commit fixture failure")):
            self.assertEqual(self.reserve(), ReservationResult.UNAVAILABLE)
        self.assertEqual(self.committed_rows(), [])
        self.assertEqual(self.reserve(), ReservationResult.RESERVED)
        self.assertEqual(len(self.committed_rows()), 1)

    def test_uncertain_commit_returns_unavailable_even_when_row_committed(self):
        commit = self.db.commit

        def commit_then_disconnect():
            commit()
            self.db.connection.close()
            raise OperationalError("uncertain commit: public fixture diagnostic")

        with patch.object(self.db, "commit", side_effect=commit_then_disconnect):
            self.assertEqual(self.reserve(), ReservationResult.UNAVAILABLE)
        self.assertEqual(len(self.committed_rows()), 1)
        self.assertEqual(self.reserve(), ReservationResult.REPLAY)

    def test_connection_failure_during_insert_is_unavailable_and_rolls_back(self):
        def disconnect(execute, sql, params, many, context):
            if "INSERT INTO" in sql:
                with self.observer() as db, db.cursor() as cursor:
                    cursor.execute("SELECT pg_terminate_backend(%s)", [self.db.connection.get_backend_pid()])
            return execute(sql, params, many, context)

        with self.db.execute_wrapper(disconnect):
            self.assertEqual(self.reserve(), ReservationResult.UNAVAILABLE)
        self.assertEqual(self.committed_rows(), [])
        self.assertEqual(self.reserve(), ReservationResult.RESERVED)

    def test_connection_refused_is_unavailable(self):
        self.db.close()
        with patch.dict(self.db.settings_dict, PORT="1", HOST="127.0.0.1"):
            self.assertEqual(self.reserve(), ReservationResult.UNAVAILABLE)
        self.assertEqual(self.committed_rows(), [])

    def test_connection_failure_after_commit_returns_unavailable_and_stays_spent(self):
        def disconnect_after_commit(execute, sql, params, many, context):
            if "clock_timestamp()" in sql and "INSERT INTO" not in sql:
                with self.observer() as db, db.cursor() as cursor:
                    cursor.execute("SELECT pg_terminate_backend(%s)", [self.db.connection.get_backend_pid()])
            return execute(sql, params, many, context)

        with self.db.execute_wrapper(disconnect_after_commit):
            self.assertEqual(self.reserve(), ReservationResult.UNAVAILABLE)
        self.assertEqual(len(self.committed_rows()), 1)
        self.db.close()
        self.assertEqual(self.reserve(), ReservationResult.REPLAY)

    def test_lock_timeout_is_unavailable_with_no_committed_reservation(self):
        with transaction.atomic():
            IngestNonce.objects.create(
                organization_uuid=self.organization_uuid, agent_uuid=self.agent_uuid,
                nonce=self.nonce, admitted_at=self.now, expires_at=self.now + timedelta(seconds=660),
            )

            def blocked_attempt():
                try:
                    return self.reserve()
                finally:
                    connections["default"].close()

            with ThreadPoolExecutor(max_workers=1) as worker:
                self.assertEqual(worker.submit(blocked_attempt).result(timeout=15), ReservationResult.UNAVAILABLE)
            self.assertEqual(self.committed_rows(), [])
            transaction.set_rollback(True)
        self.assertEqual(self.committed_rows(), [])
        self.assertEqual(self.reserve(), ReservationResult.RESERVED)

    def test_statement_timeout_is_unavailable_and_settings_are_local(self):
        with self.db.cursor() as cursor:
            cursor.execute("SHOW statement_timeout")
            original_timeout = cursor.fetchone()[0]

        def delay(execute, sql, params, many, context):
            if "INSERT INTO" in sql:
                execute("SELECT pg_sleep(11)", None, False, context)
            return execute(sql, params, many, context)

        with self.db.execute_wrapper(delay):
            self.assertEqual(self.reserve(), ReservationResult.UNAVAILABLE)
        self.assertEqual(self.committed_rows(), [])
        with self.db.cursor() as cursor:
            cursor.execute("SHOW statement_timeout")
            self.assertEqual(cursor.fetchone()[0], original_timeout)

    def test_unrelated_database_error_is_not_classified_as_replay(self):
        def invalid_insert(execute, sql, params, many, context):
            if "INSERT INTO" in sql:
                params = [*params[:-1], b"too short"]
            return execute(sql, params, many, context)

        with self.db.execute_wrapper(invalid_insert):
            self.assertEqual(self.reserve(), ReservationResult.UNAVAILABLE)
        self.assertEqual(self.committed_rows(), [])

    def test_read_only_database_is_unavailable(self):
        with self.db.cursor() as cursor:
            cursor.execute("SET default_transaction_read_only = on")
        try:
            self.assertEqual(self.reserve(), ReservationResult.UNAVAILABLE)
        finally:
            with self.db.cursor() as cursor:
                cursor.execute("SET default_transaction_read_only = off")
        self.assertEqual(self.committed_rows(), [])

    def test_invalid_inputs_are_bounded_and_do_not_access_database(self):
        for changes in (
            {"nonce": b""}, {"nonce": b"x" * 31}, {"nonce": b"x" * 33},
            {"nonce": "sensitive-nonce-input"}, {"organization_uuid": "unverified-identity"},
            {"agent_uuid": None}, {"signed_timestamp": True}, {"signed_timestamp": 0},
            {"signed_timestamp": -1}, {"signed_timestamp": 2**63}, {"signed_timestamp": "1792238400"},
        ):
            with self.subTest(changes=changes), self.assertNumQueries(0):
                with self.assertRaisesMessage(ValueError, "Invalid nonce reservation input"):
                    self.reserve(**changes)
        self.assertEqual(self.committed_rows(), [])

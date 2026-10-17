"""PostgreSQL ledger constraints; this does not enable v2 ingestion."""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier
from unittest import skipUnless
import uuid

from django.db import IntegrityError, connection, connections, transaction
from django.test import TransactionTestCase
from django.utils import timezone

from apps.ingest import models as ingest_models
from apps.organizations.models import Agent, Organization


class LedgerBackendMigrationTests(TransactionTestCase):
    def test_ledger_tables_are_created_only_on_postgresql(self):
        tables = set(connection.introspection.table_names())
        for model in (ingest_models.IngestNonce, ingest_models.IngestReceipt):
            with self.subTest(model=model.__name__):
                self.assertEqual(model._meta.db_table in tables, connection.vendor == "postgresql")


@skipUnless(connection.vendor == "postgresql", "Requires PostgreSQL constraints and concurrency")
class LedgerSchemaTests(TransactionTestCase):
    def setUp(self):
        self.assertTrue(hasattr(ingest_models, "IngestNonce"), "IngestNonce schema is missing")
        self.assertTrue(hasattr(ingest_models, "IngestReceipt"), "IngestReceipt schema is missing")
        self.nonce_model = ingest_models.IngestNonce
        self.receipt_model = ingest_models.IngestReceipt
        self.organization_uuid = uuid.uuid4()
        self.agent_uuid = uuid.uuid4()
        self.delivery_uuid = uuid.uuid4()
        self.now = timezone.now()

    def nonce_values(self, **changes):
        return {
            "organization_uuid": self.organization_uuid,
            "agent_uuid": self.agent_uuid,
            "nonce": bytes(range(32)),
            "admitted_at": self.now,
            "expires_at": self.now + timedelta(seconds=660),
            **changes,
        }

    def receipt_values(self, **changes):
        return {
            "organization_uuid": self.organization_uuid,
            "agent_uuid": self.agent_uuid,
            "delivery_uuid": self.delivery_uuid,
            "method": "POST",
            "canonical_path": "/api/v1/ingest/fail2ban/",
            "body_sha256": bytes(range(32)),
            "recorded_at": self.now,
            "http_status": 202,
            "response_body": b'{"accepted_count":1}',
            **changes,
        }

    def assert_rejected(self, model, values, constraint):
        with self.assertRaises(IntegrityError) as error:
            with transaction.atomic():
                model.objects.create(**values)
        self.assertEqual(error.exception.__cause__.diag.constraint_name, constraint)

    def test_nonce_is_unique_per_organization_and_agent(self):
        self.nonce_model.objects.create(**self.nonce_values())
        self.assert_rejected(self.nonce_model, self.nonce_values(), "ing_nonce_scope_uq")
        self.nonce_model.objects.create(**self.nonce_values(agent_uuid=uuid.uuid4()))
        self.nonce_model.objects.create(**self.nonce_values(organization_uuid=uuid.uuid4()))
        self.assertEqual(self.nonce_model.objects.count(), 3)

    def test_expired_nonce_still_conflicts_without_renewal(self):
        old = self.now - timedelta(days=1)
        nonce = self.nonce_model.objects.create(**self.nonce_values(
            admitted_at=old, expires_at=old + timedelta(seconds=660),
        ))
        self.assert_rejected(self.nonce_model, self.nonce_values(), "ing_nonce_scope_uq")
        nonce.refresh_from_db()
        self.assertEqual(nonce.admitted_at, old)
        self.assertEqual(nonce.expires_at, old + timedelta(seconds=660))

    def test_nonce_has_exactly_32_bytes(self):
        for size in (0, 31, 33):
            with self.subTest(size=size):
                self.assert_rejected(
                    self.nonce_model, self.nonce_values(nonce=b"n" * size), "ing_nonce_bytes_ck",
                )
        nonce = self.nonce_model.objects.create(**self.nonce_values())
        nonce.refresh_from_db()
        self.assertEqual(bytes(nonce.nonce), bytes(range(32)))

    def test_nonce_expiry_is_exactly_660_seconds(self):
        for interval in (timedelta(seconds=659), timedelta(seconds=661),
                         timedelta(seconds=660, microseconds=1)):
            with self.subTest(interval=interval):
                self.assert_rejected(self.nonce_model, self.nonce_values(
                    expires_at=self.now + interval,
                ), "ing_nonce_expiry_ck")

    def test_receipt_is_unique_per_organization_agent_and_delivery(self):
        self.receipt_model.objects.create(**self.receipt_values())
        for changes in ({}, {"body_sha256": b"x" * 32}, {
            "canonical_path": "/api/v1/ingest/log/", "http_status": 201,
        }):
            with self.subTest(changes=changes):
                self.assert_rejected(self.receipt_model, self.receipt_values(**changes), "ing_receipt_scope_uq")
        for changes in ({"organization_uuid": uuid.uuid4()}, {"agent_uuid": uuid.uuid4()},
                        {"delivery_uuid": uuid.uuid4()}):
            self.receipt_model.objects.create(**self.receipt_values(**changes))
        self.assertEqual(self.receipt_model.objects.count(), 4)

    def test_all_seven_receipt_routes_accept_the_documented_status(self):
        for route in ("haproxy/", "nginx/", "crowdsec/", "fail2ban/", "log/",
                      "inventory/services/", "inventory/"):
            with self.subTest(route=route):
                self.receipt_model.objects.create(**self.receipt_values(
                    delivery_uuid=uuid.uuid4(), canonical_path="/api/v1/ingest/" + route,
                    http_status=201 if route == "log/" else 202,
                ))
        self.assertEqual(self.receipt_model.objects.count(), 7)

    def test_receipt_rejects_other_methods_and_path_spellings(self):
        for method in ("GET", "post", "PUT", ""):
            with self.subTest(method=method):
                self.assert_rejected(self.receipt_model, self.receipt_values(method=method), "ing_receipt_method_ck")
        for path in ("/api/v1/ingest/fail2ban", "/api/v1/ingest/FAIL2BAN/",
                     "/api/v1/ingest/fail2ban/?", "/api/v1/ingest/%66ail2ban/",
                     "/api/v1/ingest/other/", ""):
            with self.subTest(path=path):
                self.assert_rejected(self.receipt_model, self.receipt_values(canonical_path=path), "ing_receipt_path_ck")

    def test_receipt_status_must_match_its_route(self):
        for path, status in (("fail2ban/", 201), ("log/", 202), ("fail2ban/", 200),
                             ("inventory/", 204), ("inventory/services/", 500)):
            with self.subTest(path=path, status=status):
                self.assert_rejected(self.receipt_model, self.receipt_values(
                    canonical_path="/api/v1/ingest/" + path, http_status=status,
                ), "ing_receipt_status_ck")

    def test_receipt_requires_a_uuid4_delivery(self):
        for delivery in ("123e4567-e89b-12d3-a456-426614174000",
                         "123e4567-e89b-42d3-7456-426614174000", str(uuid.UUID(int=0))):
            with self.subTest(delivery=delivery):
                self.assert_rejected(self.receipt_model, self.receipt_values(
                    delivery_uuid=uuid.UUID(delivery),
                ), "ing_receipt_v4_ck")
        for variant in "89ab":
            self.receipt_model.objects.create(**self.receipt_values(
                delivery_uuid=uuid.UUID(f"123e4567-e89b-42d3-{variant}456-426614174000"),
            ))

    def test_receipt_hash_has_exactly_32_bytes(self):
        for size in (0, 31, 33):
            with self.subTest(size=size):
                self.assert_rejected(self.receipt_model, self.receipt_values(
                    body_sha256=b"h" * size,
                ), "ing_receipt_hash_ck")

    def test_receipt_response_byte_boundaries_and_exact_storage(self):
        for body in (b"", b"x" * 65537):
            with self.subTest(size=len(body)):
                self.assert_rejected(self.receipt_model, self.receipt_values(
                    response_body=body,
                ), "ing_receipt_body_ck")
        for body in (b"0", b'"' + b"x" * 65534 + b'"', b'{"label":"\xc3\xa5"}\n'):
            receipt = self.receipt_model.objects.create(**self.receipt_values(
                delivery_uuid=uuid.uuid4(), response_body=body,
            ))
            receipt.refresh_from_db()
            self.assertEqual(bytes(receipt.response_body), body)
            self.assertEqual(bytes(receipt.body_sha256), bytes(range(32)))

    def test_all_ledger_values_are_required(self):
        for model, values in ((self.nonce_model, self.nonce_values()),
                              (self.receipt_model, self.receipt_values())):
            for field in values:
                with self.subTest(model=model.__name__, field=field):
                    with self.assertRaises(IntegrityError) as error:
                        with transaction.atomic():
                            model.objects.create(**{**values, field: None})
                    self.assertEqual(error.exception.__cause__.diag.column_name, field)

    def test_infinite_times_are_rejected_by_postgresql(self):
        nonce = self.nonce_model.objects.create(**self.nonce_values())
        receipt = self.receipt_model.objects.create(**self.receipt_values())
        for infinity in ("infinity", "-infinity"):
            for sql, pk, constraint in (
                ("UPDATE ingest_ingestnonce SET admitted_at = %s::timestamptz, "
                 "expires_at = %s::timestamptz WHERE id = %s", nonce.pk, "ing_nonce_time_ck"),
                ("UPDATE ingest_ingestreceipt SET recorded_at = %s::timestamptz "
                 "WHERE id = %s", receipt.pk, "ing_receipt_time_ck"),
            ):
                with self.subTest(infinity=infinity, constraint=constraint):
                    params = [infinity, infinity, pk] if constraint == "ing_nonce_time_ck" else [infinity, pk]
                    with self.assertRaises(IntegrityError) as error:
                        with transaction.atomic(), connection.cursor() as cursor:
                            cursor.execute(sql, params)
                    self.assertEqual(error.exception.__cause__.diag.constraint_name, constraint)

    def test_tables_are_logged_with_only_the_approved_indexes_and_no_foreign_keys(self):
        for model, scope, columns, indexes in (
            (self.nonce_model, "ing_nonce_scope_uq", ["organization_uuid", "agent_uuid", "nonce"],
             {"ingest_ingestnonce_pkey", "ing_nonce_scope_uq", "ing_nonce_expiry_idx"}),
            (self.receipt_model, "ing_receipt_scope_uq", ["organization_uuid", "agent_uuid", "delivery_uuid"],
             {"ingest_ingestreceipt_pkey", "ing_receipt_scope_uq"}),
        ):
            table = model._meta.db_table
            with self.subTest(table=table), connection.cursor() as cursor:
                constraints = connection.introspection.get_constraints(cursor, table)
                self.assertFalse(any(item["foreign_key"] for item in constraints.values()))
                self.assertTrue(constraints[scope]["unique"])
                self.assertEqual(constraints[scope]["columns"], columns)
                cursor.execute("SELECT relpersistence FROM pg_class WHERE oid = %s::regclass", [table])
                self.assertEqual(cursor.fetchone(), ("p",))
                cursor.execute(
                    "SELECT condeferrable, condeferred FROM pg_constraint "
                    "WHERE conrelid = %s::regclass AND conname = %s", [table, scope],
                )
                self.assertEqual(cursor.fetchone(), (False, False))
                cursor.execute(
                    "SELECT relname FROM pg_class JOIN pg_index ON indexrelid = oid "
                    "WHERE indrelid = %s::regclass", [table],
                )
                self.assertEqual({row[0] for row in cursor.fetchall()}, indexes)
        with connection.cursor() as cursor:
            constraints = connection.introspection.get_constraints(cursor, self.nonce_model._meta.db_table)
        self.assertEqual(constraints["ing_nonce_expiry_idx"]["columns"], ["expires_at", "id"])

    def test_ledgers_have_only_documented_columns_and_unfiltered_managers(self):
        for model, values in ((self.nonce_model, self.nonce_values()),
                              (self.receipt_model, self.receipt_values())):
            with self.subTest(model=model.__name__), connection.cursor() as cursor:
                columns = connection.introspection.get_table_description(cursor, model._meta.db_table)
                self.assertEqual({column.name for column in columns}, {"id", *values})
                self.assertTrue(all(not column.null_ok for column in columns))
                self.assertFalse(model._meta.ordering)
                record = model.objects.create(**values)
                self.assertTrue(model.objects.filter(pk=record.pk).exists())

    def test_registry_hard_deletion_does_not_remove_history(self):
        organization = Organization.objects.create(name="Ledger tenant", slug="ledger-tenant")
        agent = Agent.objects.create(organization=organization, agent_id="ledger-agent")
        identity = {"organization_uuid": organization.pk, "agent_uuid": agent.pk}
        self.nonce_model.objects.create(**self.nonce_values(**identity))
        self.receipt_model.objects.create(**self.receipt_values(**identity))
        agent.delete(hard=True)
        organization.delete(hard=True)
        self.assertEqual(self.nonce_model.objects.filter(**identity).count(), 1)
        self.assertEqual(self.receipt_model.objects.filter(**identity).count(), 1)

    def test_nonce_commit_survives_separate_receipt_rollback(self):
        with transaction.atomic(durable=True):
            nonce = self.nonce_model.objects.create(**self.nonce_values())
        with self.assertRaisesMessage(RuntimeError, "rollback receipt"):
            with transaction.atomic(durable=True):
                self.receipt_model.objects.create(**self.receipt_values())
                raise RuntimeError("rollback receipt")
        self.assertTrue(self.nonce_model.objects.filter(pk=nonce.pk).exists())
        self.assertFalse(self.receipt_model.objects.exists())

    def assert_single_concurrent_insert(self, model, values, constraint):
        barrier = Barrier(8)

        def insert():
            try:
                barrier.wait(timeout=10)
                try:
                    model.objects.create(**values)
                except IntegrityError as error:
                    self.assertEqual(error.__cause__.diag.constraint_name, constraint)
                    return False
                return True
            finally:
                connections["default"].close()

        with ThreadPoolExecutor(max_workers=8) as workers:
            results = list(workers.map(lambda _: insert(), range(8)))
        self.assertEqual(sum(results), 1)
        self.assertEqual(model.objects.count(), 1)

    def test_concurrent_nonce_reservation_has_one_winner(self):
        self.assert_single_concurrent_insert(self.nonce_model, self.nonce_values(), "ing_nonce_scope_uq")

    def test_concurrent_delivery_receipt_has_one_winner(self):
        self.assert_single_concurrent_insert(self.receipt_model, self.receipt_values(), "ing_receipt_scope_uq")

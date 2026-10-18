"""Discovery's alias and transaction contract against disposable PostgreSQL."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from datetime import timedelta
from unittest import skipUnless
from unittest.mock import patch

from django.db import DatabaseError, IntegrityError, connection, connections, transaction
from django.test import TransactionTestCase, override_settings
from django.utils import timezone

from apps.logs.models import ServerAlias
from apps.logs.services.server_discovery import ServerDiscoveryService
from apps.organizations.models import Organization


@skipUnless(connection.vendor == "postgresql", "Requires PostgreSQL transactions")
class ServerDiscoveryTests(TransactionTestCase):
    def setUp(self):
        self.db = connections["default"]
        self.org = Organization.objects.create(name="Discovery A", slug="discovery-a")
        self.other_org = Organization.objects.create(name="Discovery B", slug="discovery-b")
        self.old_time = timezone.now() - timedelta(days=1)

    def discover(self, hostname="host-å", **kwargs):
        return ServerDiscoveryService.discover_or_update_server(self.org, hostname, **kwargs)

    def committed(self):
        db = self.db.copy()
        try:
            with db.cursor() as cursor:
                cursor.execute("""
                    SELECT id, organization_id, original_hostname, last_seen
                    FROM logs_serveralias ORDER BY id
                """)
                return cursor.fetchall()
        finally:
            db.close()

    @contextmanager
    def explicit_alias(self):
        alias = "server_discovery_test"
        db = self.db.copy(alias=alias)
        connections[alias] = db

        def reject_default(execute, sql, params, many, context):
            raise AssertionError("Discovery used the default connection")

        try:
            with patch.object(type(self), "databases", self.databases | {alias}), \
                    self.db.execute_wrapper(reject_default):
                yield alias, db
        finally:
            db.close()
            del connections[alias]

    def test_discovery_creates_expected_defaults_and_preserves_existing_customizations(self):
        before = timezone.now()
        server, created = self.discover()
        self.assertTrue(created)
        self.assertEqual(server.organization_id, self.org.id)
        self.assertEqual(server.original_hostname, "host-å")
        self.assertEqual(server.display_name, "host-å")
        self.assertEqual(server.description, "Auto-discovered server")
        self.assertTrue(server.is_active)
        self.assertLessEqual(before, server.last_seen)
        self.assertLessEqual(server.last_seen, timezone.now())

        ServerAlias.objects.filter(pk=server.pk).update(
            display_name="Custom name", description="Keep me", is_active=False,
            server_type="database", environment="staging", last_seen=self.old_time,
        )
        updated, created = self.discover()
        self.assertFalse(created)
        self.assertEqual(updated.pk, server.pk)
        self.assertEqual((updated.display_name, updated.description, updated.is_active,
                          updated.server_type, updated.environment),
                         ("Custom name", "Keep me", False, "database", "staging"))
        self.assertEqual(updated.updated_at, server.updated_at)
        self.assertGreater(updated.last_seen, self.old_time)
        self.assertEqual(self.committed(), [(
            server.pk, self.org.id, "host-å", updated.last_seen,
        )])

    def test_hostname_exclusions_do_not_query_either_alias(self):
        def reject_query(execute, sql, params, many, context):
            raise AssertionError("Excluded hostname touched the database")

        with self.explicit_alias() as (alias, db), db.execute_wrapper(reject_query):
            for hostname in (None, "", "unknown", "nginx", "haproxy", "fail2ban", "crowdsec"):
                for kwargs in ({}, {"using": alias}):
                    with self.subTest(hostname=hostname, kwargs=kwargs):
                        self.assertEqual(self.discover(hostname, **kwargs), (None, False))
        self.assertEqual(self.committed(), [])
        # Exclusions are exact matches; discovery does not normalize hostnames.
        self.assertTrue(self.discover("NGINX")[1])

    def test_explicit_alias_overrides_read_and_write_routers_for_create_and_update(self):
        with self.explicit_alias() as (alias, db), \
                patch("django.db.router.db_for_read", return_value="default"), \
                patch("django.db.router.db_for_write", return_value="default"):
            server, created = self.discover(using=alias)
            self.assertTrue(created)
            self.assertEqual(server._state.db, alias)
            updated, created = self.discover(using=alias)
            self.assertFalse(created)
            self.assertEqual(updated.pk, server.pk)
            self.assertGreaterEqual(updated.last_seen, server.last_seen)
        self.assertEqual(self.committed(), [(
            server.pk, self.org.id, "host-å", updated.last_seen,
        )])

    def test_omitting_alias_preserves_router_selection(self):
        with self.explicit_alias() as (alias, db), \
                patch("django.db.router.db_for_write", return_value=alias):
            self.org = Organization.objects.using(alias).get(pk=self.org.pk)
            server, created = self.discover()
            self.assertTrue(created)
            self.assertEqual(server._state.db, alias)
            updated, created = self.discover()
            self.assertFalse(created)
            self.assertEqual(updated.pk, server.pk)
        self.assertEqual(len(self.committed()), 1)

    def test_update_last_seen_honors_explicit_alias_even_for_default_loaded_instance(self):
        server, _ = self.discover()
        with self.explicit_alias() as (alias, db), \
                patch("django.db.router.db_for_write", return_value="default"):
            self.assertIsNone(server.update_last_seen(using=alias))
            self.assertEqual(server._state.db, alias)
        self.assertEqual(self.committed()[0][3], server.last_seen)

    def test_update_last_seen_without_alias_preserves_instance_database(self):
        with self.explicit_alias() as (alias, db):
            server, _ = self.discover(using=alias)
            self.assertIsNone(server.update_last_seen())
            self.assertEqual(server._state.db, alias)
        self.assertEqual(self.committed()[0][3], server.last_seen)

    def test_same_hostname_remains_isolated_by_organization(self):
        for using in ("default", "server_discovery_test"):
            with self.subTest(using=using), ExitStack() as stack:
                if using != "default":
                    stack.enter_context(self.explicit_alias())
                first, _ = self.discover(using=using)
                second, created = ServerDiscoveryService.discover_or_update_server(
                    self.other_org, "host-å", using=using,
                )
                self.assertTrue(created)
                self.assertNotEqual(first.pk, second.pk)
                ServerAlias.objects.using(using).filter(pk=second.pk).update(last_seen=self.old_time)
                updated, created = self.discover(using=using)
                self.assertFalse(created)
                self.assertEqual(updated.pk, first.pk)
                self.assertEqual(ServerAlias.objects.using(using).get(pk=second.pk).last_seen,
                                 self.old_time)
            self.assertEqual({row[1] for row in self.committed()}, {self.org.id, self.other_org.id})
            ServerAlias.objects.all().delete()

    def test_outer_commit_and_rollback_control_new_rows_and_timestamp_updates(self):
        for using in ("default", "server_discovery_test"):
            for rollback in (False, True):
                with self.subTest(using=using, rollback=rollback):
                    ServerAlias.objects.all().delete()
                    existing = ServerAlias.objects.create(
                        organization=self.org, original_hostname="existing", display_name="Existing",
                        last_seen=self.old_time,
                    )
                    original = self.committed()
                    with ExitStack() as stack:
                        db = self.db
                        if using != "default":
                            _, db = stack.enter_context(self.explicit_alias())
                        with transaction.atomic(using=using):
                            new, created = self.discover("new", using=using)
                            self.assertTrue(created)
                            updated, created = self.discover("existing", using=using)
                            self.assertFalse(created)
                            self.assertEqual(updated.pk, existing.pk)
                            self.assertEqual(self.committed(), original)
                            self.assertTrue(db.in_atomic_block)
                            self.assertEqual(len(db.atomic_blocks), 1)
                            self.assertFalse(db.needs_rollback)
                            self.assertEqual(db.run_on_commit, [])
                            if rollback:
                                transaction.set_rollback(True, using=using)
                    self.assertEqual(self.committed(), original if rollback else [
                        (existing.pk, self.org.id, "existing", updated.last_seen),
                        (new.pk, self.org.id, "new", new.last_seen),
                    ])

    def test_real_uniqueness_race_recovers_without_losing_outer_writes(self):
        for using in ("default", "server_discovery_test"):
            with self.subTest(using=using):
                ServerAlias.objects.all().delete()
                statements, conflicts, writer_pids = [], [], []

                def competing_writer():
                    db = connections["default"]
                    try:
                        with db.cursor() as cursor:
                            cursor.execute("SELECT pg_backend_pid()")
                            writer_pids.append(cursor.fetchone()[0])
                        return ServerAlias.objects.create(
                            organization_id=self.org.id, original_hostname="race",
                            display_name="Winner", last_seen=self.old_time,
                        ).pk
                    finally:
                        db.close()

                with ExitStack() as stack, ThreadPoolExecutor(max_workers=1) as workers:
                    db = self.db
                    if using != "default":
                        _, db = stack.enter_context(self.explicit_alias())
                    with db.cursor() as cursor:
                        cursor.execute("SELECT pg_backend_pid()")
                        caller_pid = cursor.fetchone()[0]

                    def race_insert(execute, sql, params, many, context):
                        statements.append(sql)
                        if (sql.startswith('INSERT INTO "logs_serveralias"')
                                and "race" in params and not writer_pids):
                            workers.submit(competing_writer).result(timeout=5)
                            try:
                                return execute(sql, params, many, context)
                            except IntegrityError as error:
                                conflicts.append(error.__cause__.pgcode)
                                raise
                        return execute(sql, params, many, context)

                    with transaction.atomic(using=using), db.execute_wrapper(race_insert):
                        self.discover("sentinel", using=using)
                        server, created = self.discover("race", using=using)
                        self.assertFalse(created)
                        self.assertEqual(server.display_name, "Winner")
                        self.assertGreater(server.last_seen, self.old_time)
                        self.assertFalse(db.needs_rollback)
                        self.assertEqual(self.committed(), [(
                            server.pk, self.org.id, "race", self.old_time,
                        )])
                        self.discover("after-race", using=using)
                self.assertEqual(len(writer_pids), 1)
                self.assertNotEqual(writer_pids[0], caller_pid)
                self.assertEqual(conflicts, ["23505"])
                self.assertTrue(any(sql.startswith("ROLLBACK TO SAVEPOINT") for sql in statements))
                self.assertEqual({row[2] for row in self.committed()},
                                 {"sentinel", "race", "after-race"})

    def test_unexpected_database_errors_propagate_and_outer_work_rolls_back(self):
        for using in ("default", "server_discovery_test"):
            for operation in ("SELECT", "INSERT", "UPDATE"):
                with self.subTest(using=using, operation=operation):
                    ServerAlias.objects.all().delete()
                    if operation == "UPDATE":
                        ServerAlias.objects.create(
                            organization=self.org, original_hostname="target", display_name="Target",
                            last_seen=self.old_time,
                        )
                    original = self.committed()
                    with ExitStack() as stack:
                        db = self.db
                        if using != "default":
                            _, db = stack.enter_context(self.explicit_alias())

                        def fail_query(execute, sql, params, many, context):
                            if sql.startswith(operation) and '"logs_serveralias"' in sql:
                                return execute("SELECT 1 / 0", None, False, context)
                            return execute(sql, params, many, context)

                        with self.assertRaises(DatabaseError) as error:
                            with transaction.atomic(using=using):
                                self.discover("sentinel", using=using)
                                with db.execute_wrapper(fail_query):
                                    self.discover("target", using=using)
                        self.assertEqual(error.exception.__cause__.pgcode, "22012")
                    self.assertEqual(self.committed(), original)

    def test_unrelated_integrity_error_is_not_treated_as_successful_discovery(self):
        def invalid_insert(execute, sql, params, many, context):
            if sql.startswith('INSERT INTO "logs_serveralias"'):
                return execute('INSERT INTO "logs_serveralias" DEFAULT VALUES', None, False, context)
            return execute(sql, params, many, context)

        with self.assertRaises(IntegrityError) as error:
            with transaction.atomic(), self.db.execute_wrapper(invalid_insert):
                self.discover()
        self.assertEqual(error.exception.__cause__.pgcode, "23502")
        self.assertEqual(self.committed(), [])

    @override_settings(ENABLE_GEO_LOOKUP=True)
    def test_discovery_has_no_network_publication_or_commit_hooks(self):
        with ExitStack() as stack:
            for target in (
                "socket.socket.connect", "socket.create_connection",
                "celery.app.task.Task.apply_async", "django.db.transaction.on_commit",
                "django.db.backends.base.base.BaseDatabaseWrapper.on_commit",
            ):
                stack.enter_context(patch(target, side_effect=AssertionError(target)))
            with self.explicit_alias() as (alias, db):
                for rollback in (False, True):
                    with transaction.atomic(using=alias):
                        server, _ = self.discover(f"effects-{rollback}", using=alias)
                        self.discover(f"effects-{rollback}", using=alias)
                        self.assertEqual(db.run_on_commit, [])
                        if rollback:
                            transaction.set_rollback(True, using=alias)
        self.assertEqual([row[2] for row in self.committed()], ["effects-False"])

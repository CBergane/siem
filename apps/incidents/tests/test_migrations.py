from django.apps import apps
from importlib import import_module
from unittest.mock import patch
from django.db import DatabaseError, connection, transaction
from django.db.models.query import QuerySet
from django.db.migrations.autodetector import MigrationAutodetector
from django.db.migrations.exceptions import IrreversibleError
from django.db.migrations.executor import MigrationExecutor
from django.db.migrations.state import ProjectState
from django.test import TransactionTestCase

from apps.alerts.models import AlertHistory, AlertRule
from apps.organizations.models import Organization


class IncidentMigrationTests(TransactionTestCase):
    def setUp(self):
        if connection.vendor != "postgresql" or connection.pg_version // 10000 != 16:
            self.skipTest("Requires the separately reported disposable PostgreSQL 16 run")

    def test_empty_reverse_forward_preserves_old_alert_rows(self):
        org = Organization.objects.create(name="Before incident rollout", slug="before-rollout")
        rule = AlertRule.objects.create(organization=org, name="Preserved rule")
        alert = AlertHistory.objects.create(organization=org, alert_rule=rule, event_count=71,
            details={"top_ips": [["192.0.2.7", 71]]}, notifications_sent=[{"status": "sent"}])
        before = AlertHistory.all_objects.filter(pk=alert.pk).values().get()
        executor = MigrationExecutor(connection)
        targets = executor.loader.graph.leaf_nodes()
        try:
            executor.migrate([("incidents", None)])
            with connection.cursor() as cursor:
                cursor.execute("SELECT to_regclass('public.incidents_incident')")
                self.assertIsNone(cursor.fetchone()[0])
            self.assertEqual(AlertHistory.all_objects.filter(pk=alert.pk).values().get(), before)
        finally:
            MigrationExecutor(connection).migrate(targets)
        self.assertEqual(AlertHistory.all_objects.filter(pk=alert.pk).values().get(), before)
        with connection.cursor() as cursor:
            cursor.execute("SELECT indisvalid FROM pg_index WHERE indexrelid IN ('inc_alert_org_id_uq'::regclass,'inc_member_org_id_uq'::regclass)")
            self.assertEqual(cursor.fetchall(), [(True,), (True,)])

    def test_current_model_state_has_no_pending_incident_parent_changes(self):
        executor = MigrationExecutor(connection)
        changes = MigrationAutodetector(executor.loader.project_state(), ProjectState.from_apps(apps)).changes(graph=executor.loader.graph)
        self.assertFalse(set(changes) & {"incidents", "alerts", "organizations"}, list(changes))

    def test_populated_reverse_refused_without_losing_guards(self):
        from apps.incidents.tests.test_integrity import IncidentIntegrityTests
        fixture = IncidentIntegrityTests()
        fixture.setUp()
        with self.assertRaises(IrreversibleError):
            MigrationExecutor(connection).migrate([("incidents", "0001_initial")])
        with connection.cursor() as cursor:
            cursor.execute("SELECT count(*) FROM pg_trigger WHERE tgname='inc_note_immutable_guard' AND tgenabled='A'")
            self.assertEqual(cursor.fetchone()[0], 1)

    def test_missing_guard_migration_is_not_complete_persistence(self):
        executor = MigrationExecutor(connection)
        targets = executor.loader.graph.leaf_nodes()
        try:
            executor.migrate([("incidents", "0001_initial")])
            with connection.cursor() as cursor:
                cursor.execute("SELECT count(*) FROM pg_trigger WHERE tgname='inc_note_immutable_guard'")
                self.assertEqual(cursor.fetchone()[0], 0)
        finally:
            MigrationExecutor(connection).migrate(targets)

    def test_reverse_locks_history_before_emptiness_checks(self):
        tables = ['incidents_incident', 'incidents_incidentactivity', 'incidents_incidentnote', 'incidents_incidentalert']
        original_exists = QuerySet.exists
        class RollbackProbe(Exception): pass
        def inspect_locks(queryset):
            if queryset.model._meta.app_label == 'incidents':
                with connection.cursor() as cursor:
                    cursor.execute("SELECT count(DISTINCT relation) FROM pg_locks WHERE pid=pg_backend_pid() AND mode='AccessExclusiveLock' AND granted AND relation=ANY(ARRAY(SELECT oid FROM pg_class WHERE relname=ANY(%s)))", [tables])
                    self.assertEqual(cursor.fetchone()[0], 4, "All history tables must be write-locked before emptiness is checked")
            return original_exists(queryset)
        executor = MigrationExecutor(connection)
        historical = executor.loader.project_state().apps
        for module, function in [('0001_initial','prevent_history_loss'), ('0002_integrity_guards','backwards')]:
            with self.subTest(migration=module), self.assertRaises(RollbackProbe), transaction.atomic():
                with connection.schema_editor(atomic=False) as editor, patch.object(QuerySet, 'exists', inspect_locks):
                    getattr(import_module('apps.incidents.migrations.'+module),function)(historical,editor)
                raise RollbackProbe()

    def test_parent_index_migrations_resume_after_interruption(self):
        executor = MigrationExecutor(connection)
        targets = executor.loader.graph.leaf_nodes()
        executor.migrate([('incidents',None)])
        try:
            for module, table, name in [
                ('apps.alerts.migrations.0002_alerthistory_inc_alert_org_id_uq','alerts_alerthistory','inc_alert_org_id_uq'),
                ('apps.organizations.migrations.0005_organizationmember_inc_member_org_id_uq','organizations_organizationmember','inc_member_org_id_uq'),
            ]:
                migration=import_module(module)
                try:
                    with connection.cursor() as cursor:
                        cursor.execute(f'ALTER TABLE {table} DROP CONSTRAINT {name}')
                        cursor.execute(f'CREATE UNIQUE INDEX {name} ON {table} (organization_id,id)')
                    with connection.schema_editor(atomic=False) as editor:
                        migration.forwards(executor.loader.project_state().apps,editor)
                    with connection.cursor() as cursor:
                        cursor.execute('SELECT convalidated FROM pg_constraint WHERE conname=%s',[name])
                        self.assertEqual(cursor.fetchone(),(True,))
                finally:
                    with connection.cursor() as cursor:
                        cursor.execute('SELECT count(*) FROM pg_constraint WHERE conname=%s',[name])
                        if cursor.fetchone()[0]==0:
                            cursor.execute(f'ALTER TABLE {table} ADD CONSTRAINT {name} UNIQUE USING INDEX {name}')
        finally:
            MigrationExecutor(connection).migrate(targets)

    def test_cancelled_concurrent_index_is_recovered_and_validated(self):
        executor = MigrationExecutor(connection)
        targets = executor.loader.graph.leaf_nodes()
        executor.migrate([('incidents',None)])
        try:
            for module, table, name in [
                ('apps.alerts.migrations.0002_alerthistory_inc_alert_org_id_uq','alerts_alerthistory','inc_alert_org_id_uq'),
                ('apps.organizations.migrations.0005_organizationmember_inc_member_org_id_uq','organizations_organizationmember','inc_member_org_id_uq'),
            ]:
                migration=import_module(module)
                blocker=connection.copy(alias='incident_index_blocker')
                try:
                    with connection.cursor() as cursor: cursor.execute(f'ALTER TABLE {table} DROP CONSTRAINT {name}')
                    with blocker.cursor() as cursor:
                        cursor.execute('BEGIN')
                        cursor.execute(f'LOCK TABLE {table} IN ROW EXCLUSIVE MODE')
                    with self.assertRaises(DatabaseError), connection.schema_editor(atomic=False) as editor:
                        migration.forwards(executor.loader.project_state().apps,editor)
                    with blocker.cursor() as cursor: cursor.execute('ROLLBACK')
                    blocker.close()
                    with connection.cursor() as cursor:
                        cursor.execute('SELECT indisvalid FROM pg_index WHERE indexrelid=%s::regclass',[name])
                        self.assertEqual(cursor.fetchone(),(False,))
                    with connection.schema_editor(atomic=False) as editor:
                        migration.forwards(executor.loader.project_state().apps,editor)
                    with connection.cursor() as cursor:
                        cursor.execute('SELECT indisvalid FROM pg_index WHERE indexrelid=%s::regclass',[name])
                        self.assertEqual(cursor.fetchone(),(True,))
                finally:
                    blocker.close()
                    with connection.cursor() as cursor:
                        cursor.execute('SELECT count(*) FROM pg_constraint WHERE conname=%s',[name])
                        if cursor.fetchone()[0]==0:
                            cursor.execute(f'DROP INDEX IF EXISTS {name}')
                            cursor.execute(f'CREATE UNIQUE INDEX {name} ON {table} (organization_id,id)')
                            cursor.execute(f'ALTER TABLE {table} ADD CONSTRAINT {name} UNIQUE USING INDEX {name}')
        finally:
            MigrationExecutor(connection).migrate(targets)

import secrets
import uuid
from unittest.mock import Mock, patch

from django.db import DatabaseError, connection, connections, transaction
from django.test import SimpleTestCase, TestCase, TransactionTestCase

from apps.incidents.readiness import IncidentBackendUnavailable, require_incident_backend


class UnsupportedBackendTests(SimpleTestCase):
    def test_sqlite_rejected_before_cursor_or_table_access(self):
        db = Mock(vendor="sqlite")
        with patch("apps.incidents.readiness.connections", {"default": db}):
            with self.assertRaises(IncidentBackendUnavailable) as caught:
                require_incident_backend()
        self.assertEqual(caught.exception.status_code, 503)
        db.cursor.assert_not_called()


class NonIncidentDeletionTests(TestCase):
    def test_existing_parent_deletion_without_incident_rows(self):
        from django.contrib.auth import get_user_model
        from apps.alerts.models import AlertHistory, AlertRule
        from apps.organizations.models import Organization, OrganizationMember
        user = get_user_model().objects.create_user(username="unlinked", email="unlinked@example.invalid")
        org = Organization.objects.create(name="Unlinked synthetic org", slug="unlinked")
        OrganizationMember.objects.create(organization=org, user=user, role="owner")
        rule = AlertRule.objects.create(organization=org, name="Unlinked rule")
        AlertHistory.objects.create(organization=org, alert_rule=rule, event_count=1)
        Organization.all_objects.filter(pk=org.pk).delete()
        user.delete()
        self.assertFalse(Organization.all_objects.filter(pk=org.pk).exists())


class RuntimeReadinessTests(TransactionTestCase):
    def setUp(self):
        if connection.vendor != "postgresql" or connection.pg_version // 10000 != 16:
            self.skipTest("Requires the separately reported disposable PostgreSQL 16 run")
        self.role = "inc_runtime_" + uuid.uuid4().hex
        self.runtime_password = secrets.token_urlsafe(32)
        self.alias = "incident_runtime_test"
        with connection.cursor() as cursor:
            cursor.execute(f'CREATE ROLE "{self.role}" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %s', [self.runtime_password])
            cursor.execute(f'GRANT USAGE ON SCHEMA public TO "{self.role}"')
            cursor.execute(f'GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO "{self.role}"')
            cursor.execute(f'GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO "{self.role}"')
            for name in ["incidentactivity", "incidentnote", "incidentalert"]:
                cursor.execute(f'REVOKE UPDATE, DELETE ON public.incidents_{name} FROM "{self.role}"')
        db = connection.copy(alias=self.alias)
        db.settings_dict["USER"] = self.role
        db.settings_dict["PASSWORD"] = self.runtime_password
        connections[self.alias] = db
        self.addCleanup(self.cleanup_runtime)
        with db.cursor() as cursor:
            cursor.execute("SELECT current_user, session_user")
            self.runtime_identity = cursor.fetchone()
        self.assertEqual(self.runtime_identity, (self.role, self.role))
        # An authentication/setup failure must not satisfy a later expected denial.
        require_incident_backend(using=self.alias)

    def cleanup_runtime(self):
        connections[self.alias].close()
        del connections[self.alias]
        with connection.cursor() as cursor:
            cursor.execute(f'DROP OWNED BY "{self.role}"')
            cursor.execute(f'DROP ROLE "{self.role}"')

    def test_restricted_runtime_ready_and_schema_owner_rejected(self):
        require_incident_backend(using=self.alias)
        with self.assertRaises(IncidentBackendUnavailable): require_incident_backend()
        with connections[self.alias].cursor() as cursor:
            cursor.execute("SELECT current_user, session_user")
            self.assertEqual(cursor.fetchone(), (self.role, self.role))

    def test_readiness_locks_survive_inside_the_callers_transaction(self):
        with transaction.atomic(using=self.alias):
            require_incident_backend(using=self.alias)
            with connections[self.alias].cursor() as cursor:
                cursor.execute("SELECT count(DISTINCT r.oid) FROM pg_locks l JOIN pg_class r ON r.oid=l.relation WHERE l.pid=pg_backend_pid() AND l.granted AND l.mode='AccessShareLock' AND r.relname=ANY(%s)", [["incidents_incident", "incidents_incidentactivity", "incidents_incidentnote", "incidents_incidentalert", "organizations_organizationmember", "alerts_alerthistory"]])
                self.assertEqual(cursor.fetchone()[0], 6)
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_get_triggerdef(oid) FROM pg_trigger WHERE tgname='inc_note_immutable_guard'")
                definition = cursor.fetchone()[0]
                cursor.execute("SET lock_timeout='100ms'")
                try:
                    with self.assertRaises(DatabaseError) as denied:
                        cursor.execute("DROP TRIGGER inc_note_immutable_guard ON public.incidents_incidentnote")
                    self.assertEqual(getattr(denied.exception.__cause__, "pgcode", None), "55P03")
                finally:
                    cursor.execute("RESET lock_timeout")
                    cursor.execute("SELECT count(*) FROM pg_trigger WHERE tgname='inc_note_immutable_guard'")
                    if cursor.fetchone()[0] == 0:
                        cursor.execute(definition)
                        cursor.execute("ALTER TABLE public.incidents_incidentnote ENABLE ALWAYS TRIGGER inc_note_immutable_guard")

    def test_runtime_cannot_truncate_alter_drop_or_disable_guards(self):
        for sql in [
            "TRUNCATE public.incidents_incidentnote",
            "ALTER TABLE public.incidents_incidentnote DISABLE TRIGGER ALL",
            "ALTER TABLE public.organizations_organizationmember DISABLE TRIGGER inc_member_identity_guard",
            "DROP TABLE public.incidents_incidentalert",
            "SET session_replication_role=replica",
            "CREATE TABLE public.incident_unreviewed (id integer)",
            "UPDATE public.incidents_incidentactivity SET sequence=sequence",
            "DELETE FROM public.incidents_incidentnote",
        ]:
            with self.subTest(sql=sql):
                with self.assertRaises(DatabaseError) as denied:
                    with connections[self.alias].cursor() as cursor: cursor.execute(sql)
                self.assertEqual(getattr(denied.exception.__cause__, "pgcode", None), "42501")
        require_incident_backend(using=self.alias)

    def test_runtime_unsafe_grants_fail_closed(self):
        with connection.cursor() as cursor:
            cursor.execute(f'GRANT TRUNCATE ON public.incidents_incidentnote TO "{self.role}"')
        with self.assertRaises(IncidentBackendUnavailable): require_incident_backend(using=self.alias)

    def test_missing_required_runtime_permission_fails_closed(self):
        require_incident_backend(using=self.alias)
        with connection.cursor() as cursor:
            cursor.execute(f'REVOKE INSERT ON public.incidents_incident FROM "{self.role}"')
        with self.assertRaises(IncidentBackendUnavailable): require_incident_backend(using=self.alias)

    def test_dropped_required_nullability_fails_closed(self):
        require_incident_backend(using=self.alias)
        with connection.cursor() as cursor:
            cursor.execute("ALTER TABLE public.incidents_incidentalert ALTER COLUMN organization_id DROP NOT NULL")
        try:
            with self.assertRaises(IncidentBackendUnavailable): require_incident_backend(using=self.alias)
        finally:
            with connection.cursor() as cursor:
                cursor.execute("ALTER TABLE public.incidents_incidentalert ALTER COLUMN organization_id SET NOT NULL")
        require_incident_backend(using=self.alias)

    def test_disabled_guard_fails_closed_and_can_recover(self):
        with connection.cursor() as cursor:
            cursor.execute("ALTER TABLE public.incidents_incidentnote DISABLE TRIGGER inc_note_immutable_guard")
        try:
            with self.assertRaises(IncidentBackendUnavailable): require_incident_backend(using=self.alias)
        finally:
            with connection.cursor() as cursor:
                cursor.execute("ALTER TABLE public.incidents_incidentnote ENABLE ALWAYS TRIGGER inc_note_immutable_guard")
        require_incident_backend(using=self.alias)

    def test_missing_constraint_fails_closed(self):
        name = "inc_link_activity_scope_fk"
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname=%s", [name])
            definition = cursor.fetchone()[0]
            cursor.execute(f'ALTER TABLE public.incidents_incidentalert DROP CONSTRAINT {name}')
        try:
            with self.assertRaises(IncidentBackendUnavailable): require_incident_backend(using=self.alias)
        finally:
            with connection.cursor() as cursor:
                cursor.execute(f'ALTER TABLE public.incidents_incidentalert ADD CONSTRAINT {name} {definition}')
        require_incident_backend(using=self.alias)

    def test_missing_migration_record_fails_closed(self):
        with connection.cursor() as cursor:
            cursor.execute("DELETE FROM django_migrations WHERE app='incidents' AND name='0002_integrity_guards' RETURNING applied")
            applied = cursor.fetchone()[0]
        try:
            with self.assertRaises(IncidentBackendUnavailable): require_incident_backend(using=self.alias)
        finally:
            with connection.cursor() as cursor:
                cursor.execute("INSERT INTO django_migrations (app,name,applied) VALUES ('incidents','0002_integrity_guards',%s)", [applied])
        require_incident_backend(using=self.alias)

    def test_same_named_but_replaced_trigger_function_fails_closed(self):
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_get_functiondef('public.inc_history_immutable()'::regprocedure)")
            definition = cursor.fetchone()[0]
            cursor.execute("CREATE OR REPLACE FUNCTION public.inc_history_immutable() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END;'")
        try:
            with self.assertRaises(IncidentBackendUnavailable): require_incident_backend(using=self.alias)
        finally:
            with connection.cursor() as cursor: cursor.execute(definition)
        require_incident_backend(using=self.alias)

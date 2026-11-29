"""Synthetic application actors and a real restricted PostgreSQL runtime login."""
import uuid
import secrets

from django.contrib.auth import get_user_model
from django.db import connection, connections
from django.test import TransactionTestCase

from apps.alerts.models import AlertHistory, AlertRule
from apps.organizations.models import Organization, OrganizationMember


class WorkflowTestCase(TransactionTestCase):
    def setUp(self):
        if connection.vendor != "postgresql" or connection.pg_version // 10000 != 16:
            self.skipTest("Requires the separately reported disposable PostgreSQL 16 run")
        self.owner_db = connections["default"]
        self.runtime_role = "inc_workflow_" + uuid.uuid4().hex
        self.runtime_password = secrets.token_urlsafe(32)
        with self.owner_db.cursor() as cursor:
            cursor.execute(f'CREATE ROLE "{self.runtime_role}" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %s', [self.runtime_password])
            cursor.execute(f'GRANT USAGE ON SCHEMA public TO "{self.runtime_role}"')
            cursor.execute(f'GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA public TO "{self.runtime_role}"')
            cursor.execute(f'GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA public TO "{self.runtime_role}"')
            for table in ["incidentactivity", "incidentnote", "incidentalert"]:
                cursor.execute(f'REVOKE UPDATE,DELETE ON incidents_{table} FROM "{self.runtime_role}"')
        connections["default"] = self.runtime_connection()
        self.addCleanup(self.restore_owner)
        self.alpha = Organization.objects.create(name="Incident Alpha", slug="workflow-alpha")
        self.beta = Organization.objects.create(name="Incident Beta", slug="workflow-beta")
        self.actors = {}
        for org in [self.alpha, self.beta]:
            for role in ["owner", "admin", "analyst", "readonly", "super"]:
                name = org.slug + "-" + role
                user = get_user_model().objects.create_user(username=name, email=name+"@example.invalid", is_superuser=role == "super")
                member = OrganizationMember.objects.create(organization=org, user=user, role="analyst" if role == "super" else role)
                self.actors[(org.pk, role)] = (user, member)
        self.multi = get_user_model().objects.create_user(username="workflow-multi", email="multi@example.invalid", is_superuser=True)
        for org in [self.alpha, self.beta]:
            OrganizationMember.objects.create(organization=org, user=self.multi, role="analyst")
        self.no_membership = get_user_model().objects.create_user(username="workflow-global", email="global@example.invalid", is_superuser=True, is_staff=True)
        self.rule = AlertRule.objects.create(organization=self.alpha, name="Synthetic threshold")
        self.other_rule = AlertRule.objects.create(organization=self.beta, name="Other tenant threshold")
        self.alert = self.new_alert()
        self.other_alert = AlertHistory.objects.create(organization=self.beta, alert_rule=self.other_rule, event_count=99)
        self.user, self.member = self.actors[(self.alpha.pk, "owner")]

    def runtime_connection(self):
        db = self.owner_db.copy(alias="default")
        db.settings_dict["USER"] = self.runtime_role
        db.settings_dict["PASSWORD"] = self.runtime_password
        return db

    def restore_owner(self):
        connections["default"].close()
        connections["default"] = self.owner_db
        with self.owner_db.cursor() as cursor:
            cursor.execute(f'DROP OWNED BY "{self.runtime_role}"')
            cursor.execute(f'DROP ROLE "{self.runtime_role}"')

    def new_alert(self, **kwargs):
        return AlertHistory.objects.create(organization=self.alpha, alert_rule=self.rule, event_count=42, **kwargs)

    def create_incident(self, *, actor=None, org=None, alert=None, **kwargs):
        from apps.incidents.services import create_from_alert
        values = dict(title="Synthetic investigation", description="Original description", severity="high")
        values.update(kwargs)
        return create_from_alert(actor_user_id=(actor or self.user).pk, org_id=(org or self.alpha).pk,
            alert_id=(alert or self.alert).pk, **values)

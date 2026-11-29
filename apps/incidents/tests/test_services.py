import threading
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from django.core.exceptions import PermissionDenied, ValidationError
from django.db import connections, transaction
from django.http import Http404

from apps.alerts.models import AlertHistory
from apps.incidents.models import Incident, IncidentActivity, IncidentAlert, IncidentNote
from apps.incidents.services import IncidentConflict, create_from_alert
from apps.logs.models import SecurityLog
from .workflow_fixtures import WorkflowTestCase


class CreationServiceTests(WorkflowTestCase):
    def test_exact_initial_state_and_evidence_preservation(self):
        before_alerts = list(AlertHistory.all_objects.order_by("pk").values())
        before_logs = list(SecurityLog.all_objects.order_by("pk").values())
        incident, created = self.create_incident()
        self.assertTrue(created)
        self.assertEqual((incident.status, incident.version, incident.assignee_member_id), ("new", 1, None))
        self.assertEqual(incident.created_by_member_id, self.member.pk)
        activity = IncidentActivity.objects.get(incident=incident)
        link = IncidentAlert.objects.get(incident=incident)
        self.assertEqual((activity.kind, activity.sequence, activity.to_status), ("created", 1, "new"))
        self.assertEqual(activity.created_at, incident.created_at)
        self.assertEqual((activity.actor_user_id_snapshot, activity.actor_role_snapshot), (self.user.pk, "owner"))
        self.assertEqual((link.alert_id, link.activity_id), (self.alert.pk, activity.pk))
        self.assertFalse(IncidentNote.objects.exists())
        self.assertEqual(list(AlertHistory.all_objects.order_by("pk").values()), before_alerts)
        self.assertEqual(list(SecurityLog.all_objects.order_by("pk").values()), before_logs)

    def test_all_roles_flags_and_both_tenants(self):
        for org, source in [(self.alpha, self.alert), (self.beta, self.other_alert)]:
            for role in ["owner", "admin", "analyst", "readonly", "super"]:
                actor, member = self.actors[(org.pk, role)]
                for enabled in [False, True]:
                    type(member).objects.filter(pk=member.pk).update(can_create_alerts=enabled,
                        can_manage_users=enabled, can_manage_api_keys=enabled, can_export_data=enabled)
                    fresh = AlertHistory.objects.create(organization=org,
                        alert_rule=self.rule if org.pk==self.alpha.pk else self.other_rule,event_count=1)
                    with self.subTest(org=org.slug, role=role, flags=enabled):
                        if role == "readonly":
                            with self.assertRaises(PermissionDenied): self.create_incident(actor=actor, org=org, alert=fresh)
                        else:
                            obj, created = self.create_incident(actor=actor, org=org, alert=fresh)
                            self.assertTrue(created)
                            self.assertEqual(obj.organization_id, org.pk)
                            self.assertEqual(IncidentActivity.objects.get(incident=obj).actor_role_snapshot,"analyst" if role=="super" else role)
        self.assertEqual(Incident.objects.count(), 16)

    def test_inactive_deleted_revoked_and_global_superuser_denied(self):
        for update in [dict(is_active=False), dict(deleted_at=self.alert.triggered_at)]:
            type(self.member).all_objects.filter(pk=self.member.pk).update(**update)
            with self.assertRaises(PermissionDenied): self.create_incident()
            type(self.member).all_objects.filter(pk=self.member.pk).update(is_active=True, deleted_at=None)
        type(self.user).objects.filter(pk=self.user.pk).update(is_active=False)
        with self.assertRaises(PermissionDenied): self.create_incident()
        with self.assertRaises(PermissionDenied): self.create_incident(actor=self.no_membership)
        with self.assertRaises(PermissionDenied): self.create_incident(actor=self.actors[(self.beta.pk,"super")][0])
        self.assertFalse(Incident.objects.exists())

    def test_foreign_alert_hidden_and_explicit_multi_membership_supported(self):
        with self.assertRaises(Http404): self.create_incident(alert=self.other_alert)
        first, _ = self.create_incident(actor=self.multi)
        second, _ = self.create_incident(actor=self.multi, org=self.beta, alert=self.other_alert)
        self.assertNotEqual(first.pk, second.pk)

    def test_duplicate_returns_existing_without_modification(self):
        first, _ = self.create_incident()
        before = Incident.objects.filter(pk=first.pk).values().get()
        second, created = self.create_incident(title="Different title", severity="low")
        self.assertFalse(created)
        self.assertEqual(first.pk, second.pk)
        self.assertEqual(Incident.objects.filter(pk=first.pk).values().get(), before)
        self.assertEqual((Incident.objects.count(), IncidentActivity.objects.count(), IncidentAlert.objects.count()), (1, 1, 1))
        with self.assertRaises(PermissionDenied): self.create_incident(actor=self.actors[(self.alpha.pk,"readonly")][0])

    def test_validation_and_safe_plain_text(self):
        for values in [dict(title=" "), dict(title="x"*256), dict(description="x"*20001),
                       dict(severity="unknown"), dict(title="bad\0text"), dict(title=["not text"])]:
            with self.subTest(values=list(values)), self.assertRaises(ValidationError): self.create_incident(**values)
        obj, _ = self.create_incident(title="<script>sentinel</script>", description="  <b>plain text</b>\n")
        self.assertEqual(obj.description, "  <b>plain text</b>\n")

    def test_activity_or_link_failure_rolls_back_every_row(self):
        for model in [IncidentActivity, IncidentAlert]:
            with self.subTest(model=model.__name__):
                with patch.object(model.objects, "create", side_effect=RuntimeError("synthetic failure")):
                    with self.assertRaises(RuntimeError): self.create_incident()
                self.assertEqual((Incident.objects.count(), IncidentActivity.objects.count(), IncidentAlert.objects.count()), (0, 0, 0))

    def test_concurrent_distinct_actors_create_exactly_one_incident(self):
        barrier = threading.Barrier(2)
        actors = [self.user, self.actors[(self.alpha.pk,"analyst")][0]]
        def create(actor):
            db = self.runtime_connection()
            connections["default"] = db
            try:
                barrier.wait(timeout=15)
                obj, created = self.create_incident(actor=actor, title="Attempt "+str(actor.pk))
                return obj.pk, created
            finally: db.close()
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(create, actors))
        self.assertEqual(results[0][0], results[1][0])
        self.assertEqual(sorted(x[1] for x in results), [False, True])
        self.assertEqual((Incident.objects.count(), IncidentActivity.objects.count(), IncidentAlert.objects.count()), (1, 1, 1))

    def test_readiness_is_inside_the_write_transaction(self):
        from apps.incidents.readiness import require_incident_backend
        def check(*args, **kwargs):
            self.assertTrue(connections["default"].in_atomic_block)
            return require_incident_backend(*args, **kwargs)
        with patch("apps.incidents.services.require_incident_backend", side_effect=check): self.create_incident()

    def test_real_unique_collision_rolls_back_then_looks_up_without_reinserting(self):
        existing,_=self.create_incident()
        event=IncidentActivity.objects.get(incident=existing)
        source=self.new_alert()
        original=IncidentActivity.objects.create
        def collide(**kwargs):
            return original(id=event.pk, **kwargs)
        with patch.object(IncidentActivity.objects,"create",side_effect=collide) as insert:
            with self.assertRaises(IncidentConflict): self.create_incident(alert=source)
            self.assertEqual(insert.call_count,1)
        self.assertEqual((Incident.objects.count(),IncidentActivity.objects.count(),IncidentAlert.objects.count()),(1,1,1))

    def test_revocation_winning_membership_lock_prevents_creation(self):
        changed, selecting, release = threading.Event(),threading.Event(),threading.Event()
        def revoke():
            db=self.runtime_connection();connections["default"]=db
            try:
                with transaction.atomic():
                    type(self.member).objects.filter(pk=self.member.pk).update(is_active=False)
                    changed.set()
                    if not release.wait(timeout=15): raise TimeoutError("revocation release")
            finally:db.close()
        def create():
            db=self.runtime_connection();connections["default"]=db
            def observe(execute,sql,params,many,context):
                if 'FROM "organizations_organizationmember"' in sql and 'FOR NO KEY UPDATE' in sql: selecting.set()
                return execute(sql,params,many,context)
            try:
                if not changed.wait(timeout=15): raise TimeoutError("revocation setup")
                with db.execute_wrapper(observe):
                    try:self.create_incident()
                    except PermissionDenied:return "forbidden"
                return "created"
            finally:db.close()
        with ThreadPoolExecutor(max_workers=2) as pool:
            revoker=pool.submit(revoke);creator=pool.submit(create)
            try:self.assertTrue(selecting.wait(timeout=15))
            finally:release.set()
            revoker.result(timeout=15)
            self.assertEqual(creator.result(timeout=15),"forbidden")
        self.assertFalse(Incident.objects.exists())

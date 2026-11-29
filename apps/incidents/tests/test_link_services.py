import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from django.core.exceptions import PermissionDenied, ValidationError
from django.db import DatabaseError, connections, transaction
from django.http import Http404
from django.utils import timezone

from apps.alerts.models import AlertHistory
from apps.incidents import services
from apps.incidents.models import Incident, IncidentActivity, IncidentAlert
from apps.incidents.readiness import IncidentBackendUnavailable
from apps.organizations.models import OrganizationMember
from .workflow_fixtures import WorkflowTestCase


class LinkServiceTests(WorkflowTestCase):
    def setUp(self):
        super().setUp()
        self.incident, _ = self.create_incident()
        self.extra = self.new_alert()

    def link(self, *, actor=None, org=None, incident=None, alert=None, version=1):
        command = getattr(services, "link_alert", None)
        self.assertTrue(callable(command), "The link_alert command is not implemented")
        return command(actor_user_id=(actor or self.user).pk, org_id=(org or self.alpha).pk,
            incident_id=(incident or self.incident).pk, alert_id=(alert or self.extra).pk,
            expected_version=version)

    def snapshot(self):
        return {model._meta.label: list(model.objects.order_by("pk").values())
            for model in (Incident, IncidentActivity, IncidentAlert, AlertHistory)}

    def test_new_link_has_one_activity_revision_and_unchanged_source(self):
        source = AlertHistory.all_objects.filter(pk=self.extra.pk).values().get()
        original = list(self.incident.activities.values())
        result = self.link()
        self.assertEqual((result.pk, result.version, result.status), (self.incident.pk, 2, "new"))
        link = IncidentAlert.objects.get(alert=self.extra)
        entry = IncidentActivity.objects.get(incident=self.incident, sequence=2)
        self.assertEqual((link.incident_id, link.organization_id, link.activity_id),
            (self.incident.pk, self.alpha.pk, entry.pk))
        self.assertEqual((entry.kind, entry.alert_id, entry.actor_member_id,
            entry.actor_user_id_snapshot, entry.actor_role_snapshot),
            ("alert_linked", self.extra.pk, self.member.pk, self.user.pk, "owner"))
        self.assertEqual(IncidentActivity.objects.filter(incident=self.incident).count(), 2)
        self.assertEqual(list(self.incident.activities.filter(sequence=1).values()), original)
        self.assertEqual(AlertHistory.all_objects.filter(pk=self.extra.pk).values().get(), source)

    def test_owner_admin_and_analyst_can_link_with_their_own_audit_identity(self):
        for version, role in enumerate(("owner", "admin", "analyst"), 1):
            actor, member = self.actors[(self.alpha.pk, role)]
            result = self.link(actor=actor, alert=self.new_alert(), version=version)
            entry = IncidentActivity.objects.get(incident=self.incident, sequence=version+1)
            self.assertEqual((result.version, entry.actor_member_id, entry.actor_role_snapshot),
                (version+1, member.pk, role))

    def test_readonly_flags_and_superuser_without_membership_do_not_grant_access(self):
        readonly, member = self.actors[(self.alpha.pk, "readonly")]
        OrganizationMember.all_objects.filter(pk=member.pk).update(can_create_alerts=True,
            can_manage_users=True, can_manage_api_keys=True, can_export_data=True)
        before = self.snapshot()
        for actor in (readonly, self.no_membership, self.actors[(self.beta.pk, "owner")][0]):
            with self.subTest(actor=actor.pk), self.assertRaises(PermissionDenied):
                self.link(actor=actor)
        self.assertEqual(self.snapshot(), before)

    def test_inactive_deleted_revoked_membership_and_inactive_user_are_denied(self):
        actor, member = self.actors[(self.alpha.pk, "analyst")]
        before = self.snapshot()
        for changes in ({"is_active": False}, {"deleted_at": timezone.now()}, {"role": "readonly"}):
            OrganizationMember.all_objects.filter(pk=member.pk).update(**changes)
            with self.assertRaises(PermissionDenied):
                self.link(actor=actor)
            OrganizationMember.all_objects.filter(pk=member.pk).update(is_active=True, deleted_at=None, role="analyst")
        type(actor).objects.filter(pk=actor.pk).update(is_active=False)
        with self.assertRaises(PermissionDenied):
            self.link(actor=actor)
        self.assertEqual(self.snapshot(), before)

    def test_foreign_and_missing_resources_are_unavailable_without_changes(self):
        foreign, _ = self.create_incident(actor=self.actors[(self.beta.pk, "owner")][0],
            org=self.beta, alert=self.other_alert)
        before = self.snapshot()
        for incident, alert in ((foreign, self.extra), (self.incident, self.other_alert),
                                (self.incident, AlertHistory(pk=uuid.uuid4()))):
            with self.subTest(incident=incident.pk, alert=alert.pk), self.assertRaises(Http404):
                self.link(incident=incident, alert=alert)
        self.assertEqual(self.snapshot(), before)

    def test_missing_incident_is_unavailable(self):
        before = self.snapshot()
        with self.assertRaises(Http404):
            self.link(incident=Incident(pk=uuid.uuid4()))
        self.assertEqual(self.snapshot(), before)

    def test_current_same_link_is_noop_but_stale_noop_conflicts(self):
        self.link()
        before = self.snapshot()
        self.assertEqual(self.link(version=2).version, 2)
        with self.assertRaises(services.IncidentConflict):
            self.link(version=1)
        self.assertEqual(self.snapshot(), before)

    def test_original_source_link_is_also_a_noop(self):
        before = self.snapshot()
        self.assertEqual(self.link(alert=self.alert).version, 1)
        self.assertEqual(self.snapshot(), before)

    def test_alert_linked_elsewhere_conflicts_without_partial_state(self):
        other, _ = self.create_incident(alert=self.extra)
        before = self.snapshot()
        with self.assertRaises(services.IncidentConflict):
            self.link()
        self.assertEqual(IncidentAlert.objects.get(alert=self.extra).incident_id, other.pk)
        self.assertEqual(self.snapshot(), before)

    def test_stale_new_link_does_not_change_state_or_history(self):
        services.assign_incident(actor_user_id=self.user.pk, org_id=self.alpha.pk,
            incident_id=self.incident.pk, assignee_member_id=self.member.pk, expected_version=1)
        before = self.snapshot()
        with self.assertRaises(services.IncidentConflict):
            self.link()
        self.assertEqual(self.snapshot(), before)

    def test_investigating_allows_links_but_resolved_and_closed_reject_even_noop(self):
        current = services.transition_incident(actor_user_id=self.user.pk, org_id=self.alpha.pk,
            incident_id=self.incident.pk, to_status="investigating", explanation="", expected_version=1)
        current = self.link(version=current.version)
        for status in ("resolved", "closed"):
            current = services.transition_incident(actor_user_id=self.user.pk, org_id=self.alpha.pk,
                incident_id=self.incident.pk, to_status=status, explanation="Synthetic transition reason",
                expected_version=current.version)
            for alert in (self.extra, self.new_alert()):
                # The new source exists before the command; linking must not change it.
                expected = self.snapshot()
                with self.assertRaises(services.IncidentConflict):
                    self.link(alert=alert, version=current.version)
                self.assertEqual(self.snapshot(), expected)
            self.assertEqual(Incident.objects.get(pk=self.incident.pk).version, current.version)

    def test_archived_unlinked_alert_is_unavailable_but_existing_link_remains_noop(self):
        AlertHistory.all_objects.filter(pk=self.extra.pk).update(deleted_at=timezone.now())
        before = self.snapshot()
        with self.assertRaises(Http404):
            self.link()
        self.assertEqual(self.snapshot(), before)
        AlertHistory.all_objects.filter(pk=self.alert.pk).update(deleted_at=timezone.now())
        self.assertEqual(self.link(alert=self.alert).version, 1)

    def test_invalid_revisions_and_identifiers_are_rejected(self):
        before = self.snapshot()
        for version in (0, -1, True, "1", None):
            with self.subTest(version=version), self.assertRaises(ValidationError):
                self.link(version=version)
        with self.assertRaises(ValidationError):
            self.link(alert=AlertHistory(pk="invalid"))
        self.assertEqual(self.snapshot(), before)

    def test_real_activity_or_association_insert_failure_rolls_back_everything(self):
        for model, bad in ((IncidentActivity, {"actor_role_snapshot": "readonly"}),
                           (IncidentAlert, {"organization_id": self.beta.pk})):
            before = self.snapshot()
            create = model.objects.create
            def invalid_insert(**kwargs):
                return create(**{**kwargs, **bad})
            with patch.object(model.objects, "create", side_effect=invalid_insert):
                with self.assertRaises((services.IncidentConflict, IncidentBackendUnavailable)):
                    self.link()
            self.assertEqual(self.snapshot(), before)

    def test_link_activity_cannot_be_updated_or_deleted(self):
        self.link()
        entry = IncidentActivity.objects.get(incident=self.incident, sequence=2)
        before = self.snapshot()
        for query in ("UPDATE incidents_incidentactivity SET actor_role_snapshot='admin' WHERE id=%s",
                      "DELETE FROM incidents_incidentactivity WHERE id=%s"):
            with self.assertRaises(DatabaseError), transaction.atomic():
                with connections["default"].cursor() as cursor:
                    cursor.execute(query, [entry.pk])
        self.assertEqual(self.snapshot(), before)

    def race(self, incidents, alerts):
        barrier = threading.Barrier(2)
        actors = [self.user, self.actors[(self.alpha.pk, "admin")][0]]
        def change(index):
            db = self.runtime_connection()
            connections["default"] = db
            try:
                barrier.wait(timeout=15)
                self.link(actor=actors[index], incident=incidents[index], alert=alerts[index])
                return "linked"
            except services.IncidentConflict:
                return "conflict"
            finally:
                db.close()
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(change, (0, 1)))
        self.assertCountEqual(outcomes, ["linked", "conflict"])

    def test_concurrent_incidents_claiming_one_alert_have_one_winner(self):
        second, _ = self.create_incident(alert=self.new_alert())
        self.race([self.incident, second], [self.extra, self.extra])
        winner = IncidentAlert.objects.get(alert=self.extra).incident_id
        for incident in (self.incident, second):
            incident.refresh_from_db()
            self.assertEqual(incident.version, 2 if incident.pk == winner else 1)
            self.assertEqual(incident.activities.count(), incident.version)
        self.assertEqual(IncidentActivity.objects.filter(kind="alert_linked", alert=self.extra).count(), 1)

    def test_concurrent_same_incident_same_alert_does_not_duplicate_history(self):
        self.race([self.incident, self.incident], [self.extra, self.extra])
        self.incident.refresh_from_db()
        self.assertEqual(self.incident.version, 2)
        self.assertEqual(IncidentAlert.objects.filter(alert=self.extra).count(), 1)
        self.assertEqual(list(self.incident.activities.order_by("sequence").values_list("sequence", flat=True)), [1, 2])

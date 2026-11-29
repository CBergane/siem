import threading
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import connections
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from apps.incidents.models import Incident, IncidentActivity, IncidentNote
from apps.incidents.services import IncidentConflict, assign_incident, transition_incident
from .workflow_fixtures import WorkflowTestCase


class IncidentLifecycleServiceTests(WorkflowTestCase):
    def transition(self, incident, target, *, actor=None, explanation="", version=None, org=None):
        actor = actor or self.user
        return transition_incident(actor_user_id=actor.pk, org_id=(org or self.alpha).pk,
            incident_id=incident.pk, to_status=target, explanation=explanation,
            expected_version=incident.version if version is None else version)

    def test_owner_and_admin_complete_primary_transitions_and_reopen_with_typed_reasons(self):
        incident, _ = self.create_incident()
        owner = self.actors[(self.alpha.pk, "owner")][0]
        admin = self.actors[(self.alpha.pk, "admin")][0]
        self.transition(incident, "investigating", actor=owner)
        incident.refresh_from_db()
        self.transition(incident, "resolved", actor=owner, explanation="Evidence reviewed")
        incident.refresh_from_db()
        self.transition(incident, "investigating", actor=admin, explanation="New evidence")
        incident.refresh_from_db()
        self.transition(incident, "resolved", actor=admin, explanation="Rechecked evidence")
        incident.refresh_from_db()
        self.transition(incident, "closed", actor=admin, explanation="Containment verified")
        incident.refresh_from_db()
        self.transition(incident, "investigating", actor=owner, explanation="Reopen for follow-up")

        incident.refresh_from_db()
        activities = list(IncidentActivity.objects.filter(incident=incident).order_by("sequence"))
        self.assertEqual((incident.status, incident.version), ("investigating", 7))
        self.assertEqual([item.sequence for item in activities], list(range(1, 8)))
        self.assertEqual([item.kind for item in activities].count("status_changed"), 6)
        transitions = [item for item in activities if item.kind == "status_changed"]
        self.assertEqual([(item.from_status, item.to_status) for item in transitions], [
            ("new", "investigating"), ("investigating", "resolved"),
            ("resolved", "investigating"), ("investigating", "resolved"),
            ("resolved", "closed"), ("closed", "investigating"),
        ])
        self.assertEqual([item.note.purpose if item.note else None for item in transitions], [
            None, "resolution", "reopen_reason", "resolution", "closure", "reopen_reason",
        ])
        self.assertEqual([item.note.body for item in transitions if item.note], [
            "Evidence reviewed", "New evidence", "Rechecked evidence", "Containment verified", "Reopen for follow-up",
        ])
        self.assertTrue(all(item.actor_role_snapshot == item.actor_member.role for item in transitions))

    def test_analyst_must_be_assignee_and_can_only_progress_forward(self):
        incident, _ = self.create_incident()
        analyst, analyst_member = self.actors[(self.alpha.pk, "analyst")]
        with self.assertRaises(PermissionDenied):
            self.transition(incident, "investigating", actor=analyst)
        assigned = assign_incident(actor_user_id=self.user.pk, org_id=self.alpha.pk,
            incident_id=incident.pk, assignee_member_id=analyst_member.pk, expected_version=1)
        self.assertEqual(assigned.version, 2)
        incident.refresh_from_db()
        self.transition(incident, "investigating", actor=analyst)
        incident.refresh_from_db()
        self.transition(incident, "resolved", actor=analyst, explanation="Analyst resolution")
        incident.refresh_from_db()
        self.transition(incident, "closed", actor=analyst, explanation="Analyst closure")
        incident.refresh_from_db()
        closed_version = incident.version
        with self.assertRaises(PermissionDenied):
            self.transition(incident, "investigating", actor=analyst, explanation="Analyst reopen")
        self.assertEqual(Incident.objects.get(pk=incident.pk).version, closed_version)

        other_incident, _ = self.create_incident(alert=self.new_alert())
        other_user = get_user_model().objects.create_user(username="other-analyst", email="other-analyst@example.invalid")
        other_member = type(self.member).objects.create(organization=self.alpha, user=other_user, role="analyst")
        assign_incident(actor_user_id=self.user.pk, org_id=self.alpha.pk,
            incident_id=other_incident.pk, assignee_member_id=other_member.pk, expected_version=1)
        other_incident.refresh_from_db()
        self.transition(other_incident, "investigating", actor=self.user)
        other_incident.refresh_from_db()
        self.transition(other_incident, "resolved", actor=self.user, explanation="Owner resolution")
        other_incident.refresh_from_db()
        with self.assertRaises(PermissionDenied):
            self.transition(other_incident, "closed", actor=analyst, explanation="Unauthorized closure")
        self.assertEqual(Incident.objects.get(pk=other_incident.pk).status, "resolved")

        multi_incident, _ = self.create_incident(alert=self.new_alert())
        multi_member = type(self.member).objects.get(user=self.multi, organization=self.alpha)
        with self.assertRaises(PermissionDenied):
            self.transition(multi_incident, "investigating", actor=self.multi)
        assigned = assign_incident(actor_user_id=self.user.pk, org_id=self.alpha.pk,
            incident_id=multi_incident.pk, assignee_member_id=multi_member.pk, expected_version=1)
        self.assertEqual(assigned.version, 2)
        multi_incident.refresh_from_db()
        self.transition(multi_incident, "investigating", actor=self.multi)

    def test_readonly_inactive_revoked_and_foreign_organization_are_denied(self):
        incident, _ = self.create_incident()
        readonly = self.actors[(self.alpha.pk, "readonly")][0]
        with self.assertRaises(PermissionDenied):
            self.transition(incident, "investigating", actor=readonly)
        with self.assertRaises(PermissionDenied):
            self.transition(incident, "investigating", actor=self.actors[(self.beta.pk, "owner")][0])
        with self.assertRaises(PermissionDenied):
            self.transition(incident, "investigating", actor=self.no_membership)

        type(self.user).objects.filter(pk=self.user.pk).update(is_active=False)
        with self.assertRaises(PermissionDenied):
            self.transition(incident, "investigating")
        type(self.user).objects.filter(pk=self.user.pk).update(is_active=True)
        for change in (dict(is_active=False), dict(deleted_at=timezone.now())):
            type(self.member).all_objects.filter(pk=self.member.pk).update(**change)
            with self.assertRaises(PermissionDenied):
                self.transition(incident, "investigating")
            type(self.member).all_objects.filter(pk=self.member.pk).update(is_active=True, deleted_at=None)

    def test_invalid_edges_missing_explanations_and_oversize_explanation_are_atomic(self):
        incident, _ = self.create_incident()
        invalid = [
            ("resolved", "summary"),
            ("investigating", "unexpected explanation"),
        ]
        for status, explanation in invalid:
            with self.assertRaises(ValidationError):
                self.transition(incident, status, explanation=explanation)
        self.transition(incident, "investigating")
        incident.refresh_from_db()
        for explanation in ("", " \n\t", "x" * 20001):
            with self.assertRaises(ValidationError):
                self.transition(incident, "resolved", explanation=explanation)
        with self.assertRaises(IncidentConflict):
            self.transition(incident, "resolved", explanation="x", version=incident.version - 1)
        self.transition(incident, "resolved", explanation="Reason")
        incident.refresh_from_db()
        with self.assertRaises(ValidationError):
            self.transition(incident, "closed")
        self.transition(incident, "closed", explanation="Reason")
        incident.refresh_from_db()
        with self.assertRaises(ValidationError):
            self.transition(incident, "investigating")
        incident.refresh_from_db()
        self.assertEqual((incident.status, incident.version, IncidentNote.objects.filter(incident=incident).count(),
            IncidentActivity.objects.filter(incident=incident).count()), ("closed", 4, 2, 4))

    def test_stale_version_and_activity_failure_leave_incident_and_history_unchanged(self):
        incident, _ = self.create_incident()
        self.transition(incident, "investigating")
        incident.refresh_from_db()
        with self.assertRaises(IncidentConflict):
            self.transition(incident, "resolved", explanation="Stale resolution", version=1)
        rollback_incident, _ = self.create_incident(alert=self.new_alert())
        with patch.object(IncidentActivity.objects, "create", side_effect=RuntimeError("synthetic failure")):
            with self.assertRaises(RuntimeError):
                self.transition(rollback_incident, "investigating")
        rollback_incident.refresh_from_db()
        self.assertEqual((rollback_incident.status, rollback_incident.version,
            IncidentNote.objects.filter(incident=rollback_incident).count(),
            IncidentActivity.objects.filter(incident=rollback_incident).count()), ("new", 1, 0, 1))

    def test_concurrent_expected_version_transitions_have_one_winner(self):
        incident, _ = self.create_incident()
        barrier = threading.Barrier(2)
        actors = [self.user, self.actors[(self.alpha.pk, "admin")][0]]

        def transition(actor):
            db = self.runtime_connection()
            connections["default"] = db
            try:
                barrier.wait(timeout=15)
                transition_incident(actor_user_id=actor.pk, org_id=self.alpha.pk,
                    incident_id=incident.pk, to_status="investigating", explanation="", expected_version=1)
                return "changed"
            except IncidentConflict:
                return "conflict"
            finally:
                db.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(transition, actors))
        self.assertEqual(sorted(outcomes), ["changed", "conflict"])
        incident.refresh_from_db()
        self.assertEqual((incident.status, incident.version,
            IncidentActivity.objects.filter(incident=incident, kind="status_changed").count()),
            ("investigating", 2, 1))


class IncidentLifecycleViewTests(WorkflowTestCase):
    def setUp(self):
        super().setUp()
        self.incident, _ = self.create_incident()
        self.url = reverse("incidents:lifecycle", kwargs={"incident_id": self.incident.pk}) + f"?org={self.alpha.pk}"
        self.client = Client()
        self.client.force_login(self.user)

    def post(self, *, target="investigating", explanation="", version=None):
        return self.client.post(self.url, {"to_status": target, "explanation": explanation,
            "expected_version": self.incident.version if version is None else version})

    def test_csrf_post_authorization_and_http_method(self):
        csrf = Client(enforce_csrf_checks=True)
        csrf.force_login(self.user)
        self.assertEqual(csrf.get(self.url).status_code, 405)
        self.assertEqual(csrf.post(self.url, {"to_status":"investigating", "expected_version":1}).status_code, 403)
        csrf.get(reverse("incidents:detail", kwargs={"incident_id":self.incident.pk})+f"?org={self.alpha.pk}")
        token = csrf.cookies["csrftoken"].value
        response = csrf.post(self.url, {"csrfmiddlewaretoken":token, "to_status":"investigating", "expected_version":1},
            HTTP_REFERER="http://testserver/incidents/")
        self.assertEqual(response.status_code, 302)
        self.incident.refresh_from_db()
        admin = self.actors[(self.alpha.pk, "admin")][0]
        self.client.force_login(admin)
        self.assertEqual(self.post(target="resolved", explanation="Admin resolution").status_code, 302)

    def test_readonly_and_unassigned_analyst_direct_posts_are_rejected(self):
        readonly = self.actors[(self.alpha.pk, "readonly")][0]
        self.client.force_login(readonly)
        self.assertEqual(self.post().status_code, 403)
        analyst = self.actors[(self.alpha.pk, "analyst")][0]
        self.client.force_login(analyst)
        self.assertEqual(self.post().status_code, 403)
        self.incident.refresh_from_db()
        self.assertEqual((self.incident.status, self.incident.version,
            IncidentActivity.objects.filter(incident=self.incident).count()), ("new", 1, 1))
        foreign, _ = self.create_incident(actor=self.actors[(self.beta.pk, "owner")][0],
            org=self.beta, alert=self.other_alert)
        foreign_url = reverse("incidents:lifecycle", kwargs={"incident_id":foreign.pk}) + f"?org={self.alpha.pk}"
        self.client.force_login(self.user)
        self.assertEqual(self.client.post(foreign_url, {"to_status":"investigating", "expected_version":1}).status_code, 404)
        foreign.refresh_from_db()
        self.assertEqual((foreign.status, foreign.version, IncidentActivity.objects.filter(incident=foreign).count()), ("new", 1, 1))

    def test_explanation_validation_and_status_history_rendering(self):
        self.assertEqual(self.post(target="resolved", explanation="Summary").status_code, 400)
        self.assertEqual(self.post(explanation="").status_code, 302)
        self.incident.refresh_from_db()
        self.assertEqual(self.post(target="resolved", explanation="Resolution summary").status_code, 302)
        detail = self.client.get(reverse("incidents:detail", kwargs={"incident_id":self.incident.pk})+f"?org={self.alpha.pk}")
        self.assertContains(detail, "Lifecycle history")
        self.assertContains(detail, "New")
        self.assertContains(detail, "Investigating")
        self.assertContains(detail, "Resolution summary")
        self.assertContains(detail, "Resolution")

    def test_detail_actions_follow_role_assignment_and_status(self):
        detail = self.client.get(reverse("incidents:detail", kwargs={"incident_id":self.incident.pk})+f"?org={self.alpha.pk}")
        self.assertContains(detail, "Begin investigation")
        self.assertNotContains(detail, "Close incident")
        readonly = self.actors[(self.alpha.pk, "readonly")][0]
        self.client.force_login(readonly)
        self.assertNotContains(self.client.get(reverse("incidents:detail", kwargs={"incident_id":self.incident.pk})+f"?org={self.alpha.pk}"), "Begin investigation")

import threading
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from django.core.exceptions import PermissionDenied, ValidationError
from django.db import connections, transaction
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from apps.incidents.models import Incident, IncidentActivity, IncidentNote
from apps.incidents.services import IncidentConflict, add_incident_note
from apps.organizations.models import OrganizationMember
from .workflow_fixtures import WorkflowTestCase


class IncidentNoteServiceTests(WorkflowTestCase):
    def test_writers_append_comment_activity_and_advance_one_revision(self):
        incident, _ = self.create_incident()
        notes = []
        for version, role in enumerate(("owner", "admin", "analyst"), start=1):
            actor, member = self.actors[(self.alpha.pk, role)]
            notes.append(add_incident_note(actor_user_id=actor.pk, org_id=self.alpha.pk,
                incident_id=incident.pk, body=f"{role} note", expected_version=version))

        incident.refresh_from_db()
        activities = list(IncidentActivity.objects.filter(incident=incident).order_by("sequence"))
        self.assertEqual((incident.version, len(notes), len(activities)), (4, 3, 4))
        for offset, (note, role) in enumerate(zip(notes, ("owner", "admin", "analyst")), start=2):
            member = self.actors[(self.alpha.pk, role)][1]
            activity = activities[offset - 1]
            self.assertEqual((note.purpose, note.author_member_id, note.body), ("comment", member.pk, f"{role} note"))
            self.assertEqual((activity.kind, activity.sequence, activity.note_id), ("note_added", offset, note.pk))
            self.assertEqual((activity.actor_member_id, activity.actor_role_snapshot), (member.pk, role))
            self.assertEqual(activity.created_at, note.created_at)

    def test_readonly_foreign_and_revoked_memberships_are_denied(self):
        incident, _ = self.create_incident()
        readonly = self.actors[(self.alpha.pk, "readonly")][0]
        with self.assertRaises(PermissionDenied):
            add_incident_note(actor_user_id=readonly.pk, org_id=self.alpha.pk,
                incident_id=incident.pk, body="denied", expected_version=1)
        with self.assertRaises(PermissionDenied):
            add_incident_note(actor_user_id=self.user.pk, org_id=self.beta.pk,
                incident_id=incident.pk, body="denied", expected_version=1)
        with self.assertRaises(PermissionDenied):
            add_incident_note(actor_user_id=self.actors[(self.beta.pk, "owner")][0].pk,
                org_id=self.alpha.pk, incident_id=incident.pk, body="denied", expected_version=1)

        member = self.member
        for change in (dict(is_active=False), dict(deleted_at=timezone.now())):
            OrganizationMember.all_objects.filter(pk=member.pk).update(**change)
            with self.assertRaises(PermissionDenied):
                add_incident_note(actor_user_id=self.user.pk, org_id=self.alpha.pk,
                    incident_id=incident.pk, body="denied", expected_version=1)
            OrganizationMember.all_objects.filter(pk=member.pk).update(is_active=True, deleted_at=None)
        type(self.user).objects.filter(pk=self.user.pk).update(is_active=False)
        with self.assertRaises(PermissionDenied):
            add_incident_note(actor_user_id=self.user.pk, org_id=self.alpha.pk,
                incident_id=incident.pk, body="denied", expected_version=1)
        self.assertEqual((incident.version, IncidentNote.objects.count(), IncidentActivity.objects.count()), (1, 0, 1))

    def test_foreign_incident_is_hidden_and_invalid_bodies_are_rejected(self):
        incident, _ = self.create_incident()
        foreign, _ = self.create_incident(actor=self.actors[(self.beta.pk, "owner")][0],
            org=self.beta, alert=self.other_alert)
        for body in (None, "", " \t\n", "x" * 20001, ["not text"]):
            with self.subTest(body_type=type(body).__name__, length=len(body) if isinstance(body, str) else None):
                with self.assertRaises(ValidationError):
                    add_incident_note(actor_user_id=self.user.pk, org_id=self.alpha.pk,
                        incident_id=incident.pk, body=body, expected_version=1)
        from django.http import Http404
        with self.assertRaises(Http404):
            add_incident_note(actor_user_id=self.user.pk, org_id=self.alpha.pk,
                incident_id=foreign.pk, body="hidden", expected_version=1)
        self.assertEqual(IncidentNote.objects.count(), 0)

    def test_stale_revision_and_non_open_status_are_conflicts(self):
        incident, _ = self.create_incident()
        add_incident_note(actor_user_id=self.user.pk, org_id=self.alpha.pk,
            incident_id=incident.pk, body="first", expected_version=1)
        with self.assertRaises(IncidentConflict):
            add_incident_note(actor_user_id=self.user.pk, org_id=self.alpha.pk,
                incident_id=incident.pk, body="stale", expected_version=1)

        now = timezone.now()
        with transaction.atomic():
            Incident.objects.filter(pk=incident.pk).update(version=3, status="investigating", updated_at=now)
            IncidentActivity.objects.create(organization=self.alpha, incident=incident, actor_member=self.member,
                actor_user_id_snapshot=self.user.pk, actor_role_snapshot="owner", sequence=3,
                kind="status_changed", from_status="new", to_status="investigating", created_at=now)
            resolution = IncidentNote.objects.create(organization=self.alpha, incident=incident,
                author_member=self.member, purpose="resolution", body="Synthetic resolution", created_at=now)
            Incident.objects.filter(pk=incident.pk).update(version=4, status="resolved", resolved_at=now, updated_at=now)
            IncidentActivity.objects.create(organization=self.alpha, incident=incident, actor_member=self.member,
                actor_user_id_snapshot=self.user.pk, actor_role_snapshot="owner", sequence=4,
                kind="status_changed", from_status="investigating", to_status="resolved",
                note=resolution, created_at=now)
        with self.assertRaises(IncidentConflict):
            add_incident_note(actor_user_id=self.user.pk, org_id=self.alpha.pk,
                incident_id=incident.pk, body="after resolution", expected_version=4)
        incident.refresh_from_db()
        self.assertEqual((incident.status, incident.version, IncidentNote.objects.filter(incident=incident).count()),
            ("resolved", 4, 2))

    def test_closed_incident_rejects_comment_without_mutating_ledger(self):
        incident, _ = self.create_incident()
        now = timezone.now()
        with transaction.atomic():
            for sequence, source, target, purpose in (
                (2, "new", "investigating", None),
                (3, "investigating", "resolved", "resolution"),
                (4, "resolved", "closed", "closure"),
            ):
                note = IncidentNote.objects.create(organization=self.alpha, incident=incident,
                    author_member=self.member, purpose=purpose, body="Synthetic transition") if purpose else None
                Incident.objects.filter(pk=incident.pk).update(version=sequence, status=target,
                    updated_at=now, resolved_at=now if target in ("resolved", "closed") else None,
                    closed_at=now if target == "closed" else None)
                IncidentActivity.objects.create(organization=self.alpha, incident=incident,
                    actor_member=self.member, actor_user_id_snapshot=self.user.pk,
                    actor_role_snapshot="owner", sequence=sequence, kind="status_changed",
                    from_status=source, to_status=target, note=note)

        incident.refresh_from_db()
        before = (incident.version, IncidentNote.objects.filter(incident=incident).count(),
            list(IncidentActivity.objects.filter(incident=incident).order_by("sequence")
                .values_list("sequence", "kind", "note_id")))
        self.assertEqual(incident.status, "closed")
        with self.assertRaises(IncidentConflict):
            add_incident_note(actor_user_id=self.user.pk, org_id=self.alpha.pk,
                incident_id=incident.pk, body="not allowed", expected_version=incident.version)
        incident.refresh_from_db()
        after = (incident.version, IncidentNote.objects.filter(incident=incident).count(),
            list(IncidentActivity.objects.filter(incident=incident).order_by("sequence")
                .values_list("sequence", "kind", "note_id")))
        self.assertEqual(after, before)

    def test_note_and_activity_roll_back_together_on_activity_failure(self):
        incident, _ = self.create_incident()
        with patch.object(IncidentActivity.objects, "create", side_effect=RuntimeError("synthetic failure")):
            with self.assertRaises(RuntimeError):
                add_incident_note(actor_user_id=self.user.pk, org_id=self.alpha.pk,
                    incident_id=incident.pk, body="rollback", expected_version=1)
        incident.refresh_from_db()
        self.assertEqual((incident.version, IncidentNote.objects.filter(incident=incident).count(),
            IncidentActivity.objects.filter(incident=incident).count()), (1, 0, 1))

    def test_concurrent_same_revision_note_writes_have_one_winner(self):
        incident, _ = self.create_incident()
        barrier = threading.Barrier(2)
        actors = [self.user, self.actors[(self.alpha.pk, "analyst")][0]]

        def add(actor):
            db = self.runtime_connection()
            connections["default"] = db
            try:
                barrier.wait(timeout=15)
                add_incident_note(actor_user_id=actor.pk, org_id=self.alpha.pk,
                    incident_id=incident.pk, body=f"note from {actor.pk}", expected_version=1)
                return "created"
            except IncidentConflict:
                return "conflict"
            finally:
                db.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(add, actors))
        self.assertEqual(sorted(outcomes), ["conflict", "created"])
        incident.refresh_from_db()
        self.assertEqual((incident.version, IncidentNote.objects.filter(incident=incident).count(),
            IncidentActivity.objects.filter(incident=incident).count()), (2, 1, 2))


class IncidentNoteViewTests(WorkflowTestCase):
    def setUp(self):
        super().setUp()
        self.client.force_login(self.user)
        self.incident, _ = self.create_incident()
        self.detail_url = reverse("incidents:detail", kwargs={"incident_id": self.incident.pk}) + f"?org={self.alpha.pk}"
        self.note_url = reverse("incidents:add_note", kwargs={"incident_id": self.incident.pk}) + f"?org={self.alpha.pk}"

    def test_csrf_post_authorization_read_access_and_method_restrictions(self):
        csrf_client = Client(enforce_csrf_checks=True)
        csrf_client.force_login(self.user)
        self.assertEqual(csrf_client.post(self.note_url, {"body":"comment", "expected_version":1}).status_code, 403)
        csrf_client.get(self.detail_url)
        token = csrf_client.cookies["csrftoken"].value
        response = csrf_client.post(self.note_url, {"body":"comment", "expected_version":1,
            "csrfmiddlewaretoken":token})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.get(self.note_url).status_code, 405)

        readonly = self.actors[(self.alpha.pk, "readonly")][0]
        self.client.force_login(readonly)
        detail = self.client.get(self.detail_url)
        self.assertContains(detail, "comment")
        self.assertNotContains(detail, 'name="body"')
        self.assertEqual(self.client.post(self.note_url, {"body":"denied", "expected_version":2}).status_code, 403)
        self.incident.refresh_from_db()
        self.assertEqual((self.incident.version, IncidentNote.objects.filter(incident=self.incident).count()), (2, 1))

    def test_writer_roles_and_tenant_scoping(self):
        for role in ("admin", "analyst"):
            actor = self.actors[(self.alpha.pk, role)][0]
            self.client.force_login(actor)
            response = self.client.post(self.note_url, {"body":role, "expected_version":self.incident.version})
            self.assertEqual(response.status_code, 302)
            self.incident.refresh_from_db()

        foreign, _ = self.create_incident(actor=self.actors[(self.beta.pk, "owner")][0],
            org=self.beta, alert=self.other_alert)
        foreign_url = reverse("incidents:add_note", kwargs={"incident_id":foreign.pk}) + f"?org={self.alpha.pk}"
        self.assertEqual(self.client.post(foreign_url, {"body":"hidden", "expected_version":1}).status_code, 404)
        self.assertEqual(IncidentNote.objects.filter(incident=foreign).count(), 0)

    def test_multiline_user_text_is_escaped_and_status_conflicts_are_clear(self):
        payload = "<script>note-xss</script>\nsecond line"
        response = self.client.post(self.note_url, {"body":payload, "expected_version":1})
        self.assertEqual(response.status_code, 302)
        detail = self.client.get(self.detail_url)
        self.assertContains(detail, "&lt;script&gt;note-xss&lt;/script&gt;")
        self.assertNotContains(detail, "<script>note-xss</script>")
        self.assertContains(detail, "second line")
        stale = self.client.post(self.note_url, {"body":"stale", "expected_version":1})
        self.assertEqual(stale.status_code, 409)
        self.assertContains(stale, "Note conflict", status_code=409)

    def test_detail_shows_chronological_notes_and_writer_form(self):
        self.client.post(self.note_url, {"body":"first", "expected_version":1})
        self.incident.refresh_from_db()
        self.client.post(self.note_url, {"body":"second", "expected_version":self.incident.version})
        response = self.client.get(self.detail_url)
        self.assertContains(response, "Investigation notes")
        self.assertContains(response, 'name="body"')
        self.assertLess(response.content.index(b"first"), response.content.index(b"second"))

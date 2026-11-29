import threading
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from django.core.exceptions import PermissionDenied, ValidationError
from django.db import connections, transaction
from django.utils import timezone

from apps.incidents.models import Incident, IncidentActivity, IncidentNote
from apps.incidents.services import IncidentConflict, assign_incident
from .workflow_fixtures import WorkflowTestCase


class AssignmentServiceTests(WorkflowTestCase):
    def setUp(self):
        super().setUp()
        self.incident, _ = self.create_incident()
        self.owner, self.owner_member = self.actors[(self.alpha.pk, "owner")]
        self.admin, self.admin_member = self.actors[(self.alpha.pk, "admin")]
        self.analyst, self.analyst_member = self.actors[(self.alpha.pk, "analyst")]
        self.readonly, self.readonly_member = self.actors[(self.alpha.pk, "readonly")]
        self.foreign_member = self.actors[(self.beta.pk, "analyst")][1]

    def assign(self, actor=None, member=None, version=None):
        return assign_incident(actor_user_id=(actor or self.owner).pk, org_id=self.alpha.pk,
            incident_id=self.incident.pk, assignee_member_id=None if member is None else member.pk,
            expected_version=self.incident.version if version is None else version)

    def test_owner_and_admin_assign_reassign_and_unassign_with_one_audit_entry_each(self):
        assigned = self.assign(member=self.analyst_member)
        self.assertEqual((assigned.assignee_member_id, assigned.version), (self.analyst_member.pk, 2))
        reassigned = self.assign(actor=self.admin, member=self.owner_member, version=2)
        self.assertEqual((reassigned.assignee_member_id, reassigned.version), (self.owner_member.pk, 3))
        unassigned = self.assign(actor=self.admin, version=3)
        self.assertEqual((unassigned.assignee_member_id, unassigned.version), (None, 4))
        entries = list(IncidentActivity.objects.filter(incident=self.incident).order_by("sequence"))
        self.assertEqual([entry.sequence for entry in entries], [1, 2, 3, 4])
        self.assertTrue(all(entry.actor_member_id == (self.owner_member.pk if entry.sequence == 2
            else self.admin_member.pk) for entry in entries[1:]))
        self.assertEqual([entry.actor_user_id_snapshot for entry in entries[1:]],
            [self.owner.pk, self.admin.pk, self.admin.pk])
        self.assertEqual([(e.previous_assignee_id, e.new_assignee_id, e.actor_role_snapshot) for e in entries[1:]], [
            (None, self.analyst_member.pk, "owner"),
            (self.analyst_member.pk, self.owner_member.pk, "admin"),
            (self.owner_member.pk, None, "admin"),
        ])

    def test_analyst_can_claim_and_unassign_self_but_cannot_assign_another(self):
        claimed = self.assign(actor=self.analyst, member=self.analyst_member)
        self.assertEqual((claimed.assignee_member_id, claimed.version), (self.analyst_member.pk, 2))
        with self.assertRaises(PermissionDenied):
            self.assign(actor=self.analyst, member=self.owner_member, version=2)
        removed = self.assign(actor=self.analyst, version=2)
        self.assertIsNone(removed.assignee_member_id)
        self.assertEqual(removed.version, 3)
        with self.assertRaises(PermissionDenied):
            self.assign(actor=self.analyst, version=3)
        self.assertEqual(IncidentActivity.objects.filter(incident=self.incident).count(), 3)

    def test_readonly_foreign_inactive_deleted_and_revoked_targets_are_rejected(self):
        with self.assertRaises(PermissionDenied): self.assign(actor=self.readonly, member=self.analyst_member)
        with self.assertRaises(ValidationError): self.assign(member=self.foreign_member)
        for changes in ({"is_active": False}, {"deleted_at": self.incident.created_at}, {"role": "readonly"}):
            type(self.analyst_member).all_objects.filter(pk=self.analyst_member.pk).update(**changes)
            with self.assertRaises(ValidationError): self.assign(member=self.analyst_member)
            type(self.analyst_member).all_objects.filter(pk=self.analyst_member.pk).update(is_active=True,
                deleted_at=None, role="analyst")
        type(self.analyst).objects.filter(pk=self.analyst.pk).update(is_active=False)
        with self.assertRaises(ValidationError): self.assign(member=self.analyst_member)
        with self.assertRaises(ValidationError): self.assign(member=self.foreign_member, version=77)
        self.incident.refresh_from_db()
        self.assertEqual((self.incident.assignee_member_id, self.incident.version), (None, 1))
        self.assertEqual(IncidentActivity.objects.filter(incident=self.incident).count(), 1)

    def test_revoked_actor_and_membership_constrained_superusers(self):
        superuser, super_member = self.actors[(self.alpha.pk, "super")]
        self.assertEqual(self.assign(actor=superuser, member=super_member).assignee_member_id, super_member.pk)
        with self.assertRaises(PermissionDenied): self.assign(actor=self.no_membership, member=self.analyst_member)
        with self.assertRaises(PermissionDenied): self.assign(actor=self.actors[(self.beta.pk, "super")][0], member=self.analyst_member)
        type(self.admin_member).objects.filter(pk=self.admin_member.pk).update(is_active=False)
        with self.assertRaises(PermissionDenied): self.assign(actor=self.admin, member=self.owner_member)
        type(self.admin_member).objects.filter(pk=self.admin_member.pk).update(is_active=True)
        type(self.admin).objects.filter(pk=self.admin.pk).update(is_active=False)
        with self.assertRaises(PermissionDenied): self.assign(actor=self.admin, member=self.owner_member)
        self.incident.refresh_from_db()
        self.assertEqual((self.incident.assignee_member_id, self.incident.version), (super_member.pk, 2))
        self.assertEqual(IncidentActivity.objects.filter(incident=self.incident).count(), 2)

    def test_noop_preserves_revision_but_stale_noop_conflicts(self):
        self.assertEqual(self.assign().version, 1)
        with self.assertRaises(IncidentConflict): self.assign(version=0)
        self.assertEqual(IncidentActivity.objects.filter(incident=self.incident).count(), 1)

    def test_stale_assignment_conflicts_without_mutating_history(self):
        self.assign(member=self.analyst_member)
        with self.assertRaises(IncidentConflict): self.assign(actor=self.admin, member=self.owner_member, version=1)
        self.incident.refresh_from_db()
        self.assertEqual((self.incident.assignee_member_id, self.incident.version), (self.analyst_member.pk, 2))
        self.assertEqual(list(IncidentActivity.objects.filter(incident=self.incident).order_by("sequence").values_list("sequence", flat=True)), [1, 2])

    def test_closed_incident_assignment_is_rejected_and_audit_failure_rolls_back(self):
        with self.assertRaises(RuntimeError):
            with patch("apps.incidents.services.IncidentActivity.objects.create", side_effect=RuntimeError("test failure")):
                self.assign(member=self.analyst_member)
        self.incident.refresh_from_db()
        self.assertEqual((self.incident.assignee_member_id, self.incident.version), (None, 1))
        self.assertEqual(IncidentActivity.objects.filter(incident=self.incident).count(), 1)

        with transaction.atomic():
            Incident.objects.filter(pk=self.incident.pk).update(status="investigating", version=2)
            IncidentActivity.objects.create(organization=self.alpha, incident=self.incident,
                actor_member=self.owner_member, actor_user_id_snapshot=self.owner.pk,
                actor_role_snapshot="owner", sequence=2, kind="status_changed",
                from_status="new", to_status="investigating")
            note = IncidentNote.objects.create(organization=self.alpha, incident=self.incident,
                author_member=self.owner_member, purpose="resolution", body="Synthetic close-state fixture")
            Incident.objects.filter(pk=self.incident.pk).update(status="resolved", version=3,
                resolved_at=timezone.now())
            IncidentActivity.objects.create(organization=self.alpha, incident=self.incident,
                actor_member=self.owner_member, actor_user_id_snapshot=self.owner.pk,
                actor_role_snapshot="owner", sequence=3, kind="status_changed",
                from_status="investigating", to_status="resolved", note=note)
        with self.assertRaises(IncidentConflict): self.assign(version=3)
        self.incident.refresh_from_db()
        self.assertEqual((self.incident.status, self.incident.version, self.incident.assignee_member_id),
            ("resolved", 3, None))
        self.assertEqual(IncidentActivity.objects.filter(incident=self.incident).count(), 3)

    def test_concurrent_same_version_assignment_has_one_winner(self):
        barrier = threading.Barrier(2)
        actors = [self.analyst, self.admin]
        members = [self.analyst_member, self.owner_member]

        def change(index):
            db = self.runtime_connection()
            connections["default"] = db
            try:
                barrier.wait(timeout=15)
                return assign_incident(actor_user_id=actors[index].pk, org_id=self.alpha.pk,
                    incident_id=self.incident.pk, assignee_member_id=members[index].pk, expected_version=1)
            except IncidentConflict:
                return "conflict"
            finally:
                db.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(change, (0, 1)))
        self.assertEqual(sum(result != "conflict" for result in outcomes), 1)
        self.incident.refresh_from_db()
        self.assertEqual(self.incident.version, 2)
        entries = list(IncidentActivity.objects.filter(incident=self.incident).order_by("sequence"))
        self.assertEqual([entry.sequence for entry in entries], [1, 2])
        self.assertEqual(entries[-1].new_assignee_id, self.incident.assignee_member_id)

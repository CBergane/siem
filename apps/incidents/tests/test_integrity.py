"""Persistence contracts; these acceptance tests must execute on PostgreSQL 16."""
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor

from django.contrib.auth import get_user_model
from django.db import DatabaseError, IntegrityError, close_old_connections, connection, transaction
from django.db.models import F
from django.db.models.deletion import ProtectedError
from django.test import TransactionTestCase
from django.utils import timezone

from apps.alerts.models import AlertHistory, AlertRule
from apps.incidents.models import Incident, IncidentActivity, IncidentAlert, IncidentNote
from apps.organizations.models import Organization, OrganizationMember


class IncidentIntegrityTests(TransactionTestCase):
    def setUp(self):
        if connection.vendor != "postgresql" or connection.pg_version // 10000 != 16:
            self.skipTest("Requires the separately reported disposable PostgreSQL 16 run")
        self.org = Organization.objects.create(name="Incident Alpha", slug="incident-alpha")
        self.other = Organization.objects.create(name="Incident Beta", slug="incident-beta")
        self.user = get_user_model().objects.create_user(username="incident-owner", email="owner@example.invalid")
        self.member = OrganizationMember.objects.create(organization=self.org, user=self.user, role="owner")
        self.other_user = get_user_model().objects.create_user(username="incident-beta", email="beta@example.invalid")
        self.other_member = OrganizationMember.objects.create(organization=self.other, user=self.other_user, role="analyst")
        self.rule = AlertRule.objects.create(organization=self.org, name="Synthetic threshold")
        self.alert = AlertHistory.objects.create(organization=self.org, alert_rule=self.rule, event_count=42)
        self.other_rule = AlertRule.objects.create(organization=self.other, name="Other tenant")
        self.other_alert = AlertHistory.objects.create(organization=self.other, alert_rule=self.other_rule, event_count=9)
        self.incident = self.make_incident(self.alert)

    def make_incident(self, alert, *, organization=None, member=None):
        organization = organization or self.org
        member = member or self.member
        with transaction.atomic():
            incident = Incident.objects.create(organization=organization, title="Synthetic investigation",
                description="No real evidence", severity="high", created_by_member=member)
            activity = IncidentActivity.objects.create(organization=organization, incident=incident,
                actor_member=member, actor_user_id_snapshot=member.user_id,
                actor_role_snapshot=member.role, sequence=1, kind="created", alert=alert, to_status="new")
            IncidentAlert.objects.create(organization=organization, incident=incident, alert=alert, activity=activity)
        return incident

    def add_comment(self, body="Synthetic note"):
        with transaction.atomic():
            note = IncidentNote.objects.create(organization=self.org, incident=self.incident,
                author_member=self.member, purpose="comment", body=body)
            Incident.objects.filter(pk=self.incident.pk).update(version=F("version") + 1, updated_at=timezone.now())
            IncidentActivity.objects.create(organization=self.org, incident=self.incident,
                actor_member=self.member, actor_user_id_snapshot=self.user.pk,
                actor_role_snapshot="owner", sequence=2, kind="note_added", note=note)
        return note

    def reject(self, callback):
        with self.assertRaises(IntegrityError), transaction.atomic():
            callback()

    def test_valid_creation_and_many_alerts(self):
        self.assertIsInstance(self.incident.pk, uuid.UUID)
        self.assertEqual(self.incident.version, 1)
        alert = AlertHistory.objects.create(organization=self.org, alert_rule=self.rule, event_count=5)
        with transaction.atomic():
            Incident.objects.filter(pk=self.incident.pk).update(version=2, updated_at=timezone.now())
            activity = IncidentActivity.objects.create(organization=self.org, incident=self.incident,
                actor_member=self.member, actor_user_id_snapshot=self.user.pk, actor_role_snapshot="owner",
                sequence=2, kind="alert_linked", alert=alert)
            IncidentAlert.objects.create(organization=self.org, incident=self.incident, alert=alert, activity=activity)
        self.assertEqual(IncidentAlert.objects.filter(incident=self.incident).count(), 2)

    def test_cross_tenant_references_at_database_level(self):
        attempts = [
            lambda: Incident.objects.create(organization=self.org, title="Foreign creator", severity="low", created_by_member=self.other_member),
            lambda: Incident.objects.filter(pk=self.incident.pk).update(assignee_member=self.other_member, version=2),
            lambda: IncidentNote.objects.create(organization=self.other, incident=self.incident, author_member=self.other_member, purpose="comment", body="Foreign incident"),
            lambda: IncidentNote.objects.create(organization=self.org, incident=self.incident, author_member=self.other_member, purpose="comment", body="Foreign author"),
            lambda: IncidentActivity.objects.create(organization=self.org, incident=self.incident, actor_member=self.other_member,
                actor_user_id_snapshot=self.other_user.pk, actor_role_snapshot="analyst", sequence=2, kind="alert_linked", alert=self.alert),
            lambda: IncidentActivity.objects.create(organization=self.org, incident=self.incident, actor_member=self.member,
                actor_user_id_snapshot=self.user.pk, actor_role_snapshot="owner", sequence=2, kind="alert_linked", alert=self.other_alert),
        ]
        for attempt in attempts:
            with self.subTest(attempt=attempt): self.reject(attempt)

    def test_duplicate_alert_link_rolls_back_entire_creation(self):
        self.reject(lambda: self.make_incident(self.alert))
        self.assertEqual(Incident.objects.count(), 1)
        self.assertEqual(IncidentActivity.objects.count(), 1)

    def test_immutable_update_delete_and_raw_sql(self):
        note = self.add_comment()
        for model, row in [(IncidentNote, note), (IncidentActivity, IncidentActivity.objects.first()), (IncidentAlert, IncidentAlert.objects.first())]:
            for operation in ["UPDATE", "DELETE"]:
                with self.subTest(model=model.__name__, operation=operation):
                    def attempt():
                        with connection.cursor() as cursor:
                            sql = f'UPDATE "{model._meta.db_table}" SET id=id WHERE id=%s' if operation == "UPDATE" else f'DELETE FROM "{model._meta.db_table}" WHERE id=%s'
                            cursor.execute(sql, [row.pk])
                    self.reject(attempt)
        self.reject(lambda: IncidentNote.objects.filter(pk=note.pk).update(body="rewritten"))
        self.reject(lambda: IncidentNote.objects.filter(pk=note.pk).delete())

    def test_protected_parent_hard_deletion_and_soft_deletion(self):
        for obj in [self.org, self.member, self.rule, self.alert, self.user]:
            with self.subTest(model=type(obj).__name__):
                with self.assertRaises(ProtectedError), transaction.atomic():
                    obj.delete(hard=True) if hasattr(obj, "deleted_at") else obj.delete()
        for obj in [self.rule, self.alert, self.member, self.org]:
            obj.delete()
            obj.refresh_from_db()
            self.assertIsNotNone(obj.deleted_at)
        self.assertEqual(IncidentActivity.objects.count(), 1)
        self.assertEqual(IncidentAlert.objects.count(), 1)

    def test_legitimate_revocation_and_demotion_preserve_history(self):
        with transaction.atomic():
            self.member.role = "readonly"
            self.member.is_active = False
            self.member.save(update_fields=["role", "is_active"])
            self.user.is_active = False
            self.user.save(update_fields=["is_active"])
        activity = IncidentActivity.objects.get(incident=self.incident)
        self.assertEqual(activity.actor_role_snapshot, "owner")
        self.member.delete()
        self.assertEqual(IncidentActivity.objects.count(), 1)

    def test_reference_identity_changes_rejected(self):
        self.reject(lambda: OrganizationMember.all_objects.filter(pk=self.member.pk).update(user_id=self.other_user.pk))
        self.reject(lambda: OrganizationMember.all_objects.filter(pk=self.member.pk).update(organization=self.other))
        self.reject(lambda: Incident.objects.filter(pk=self.incident.pk).update(organization=self.other, version=2))
        self.reject(lambda: AlertHistory.all_objects.filter(pk=self.alert.pk).update(organization=self.other))

    def test_assignee_eligibility_without_superuser_bypass(self):
        self.other_user.is_superuser = True
        self.other_user.save(update_fields=["is_superuser"])
        for overrides in [dict(role="readonly"), dict(is_active=False), dict(deleted_at=timezone.now())]:
            user = get_user_model().objects.create_user(username=str(uuid.uuid4()), email=f"{uuid.uuid4()}@example.invalid", is_superuser=True)
            member = OrganizationMember.all_objects.create(organization=self.org, user=user, role="analyst")
            OrganizationMember.all_objects.filter(pk=member.pk).update(**overrides)
            self.reject(lambda: Incident.objects.filter(pk=self.incident.pk).update(assignee_member=member, version=2))

    def test_ledger_version_sequence_consistency_and_rollback(self):
        self.reject(lambda: Incident.objects.filter(pk=self.incident.pk).update(version=3))
        self.reject(lambda: Incident.objects.filter(pk=self.incident.pk).update(version=2))
        self.reject(lambda: IncidentActivity.objects.create(organization=self.org, incident=self.incident,
            actor_member=self.member, actor_user_id_snapshot=self.user.pk, actor_role_snapshot="owner",
            sequence=3, kind="alert_linked", alert=self.alert))
        self.incident.refresh_from_db()
        self.assertEqual(self.incident.version, 1)
        self.assertEqual(IncidentActivity.objects.count(), 1)
        self.assertEqual(IncidentNote.objects.count(), 0)

    def test_note_and_activity_payload_constraints(self):
        for body in ["", " \n\t", "x" * 20001]:
            self.reject(lambda: self.add_comment(body))
        self.reject(lambda: IncidentNote.objects.create(organization=self.org, incident=self.incident,
            author_member=self.member, purpose="comment", body="orphan"))
        note = self.add_comment("  <script>synthetic</script>\n ")
        self.assertEqual(IncidentNote.objects.get(pk=note.pk).body, "  <script>synthetic</script>\n ")

    def test_concurrent_expected_version_updates(self):
        barrier = threading.Barrier(2)
        def attempt():
            close_old_connections()
            try:
                with transaction.atomic():
                    barrier.wait(timeout=15)
                    changed = Incident.objects.filter(pk=self.incident.pk, version=1).update(version=2, updated_at=timezone.now())
                    if changed:
                        note = IncidentNote.objects.create(organization_id=self.org.pk, incident_id=self.incident.pk,
                            author_member_id=self.member.pk, purpose="comment", body="Concurrent synthetic note")
                        IncidentActivity.objects.create(organization_id=self.org.pk, incident_id=self.incident.pk,
                            actor_member_id=self.member.pk, actor_user_id_snapshot=self.user.pk,
                            actor_role_snapshot="owner", sequence=2, kind="note_added", note=note)
                    return changed
            finally: close_old_connections()
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: attempt(), range(2)))
        self.assertEqual(sorted(results), [0, 1])
        self.assertEqual(IncidentActivity.objects.count(), 2)
        self.assertEqual(IncidentNote.objects.count(), 1)

    def test_source_alert_data_unchanged_and_ack_still_works(self):
        old = AlertHistory.all_objects.filter(pk=self.alert.pk).values().get()
        self.add_comment()
        self.assertEqual(AlertHistory.all_objects.filter(pk=self.alert.pk).values().get(), old)
        self.alert.acknowledged = True
        self.alert.acknowledged_by = self.user
        self.alert.acknowledged_at = timezone.now()
        self.alert.save(update_fields=["acknowledged", "acknowledged_by", "acknowledged_at"])
        self.alert.refresh_from_db()
        self.assertTrue(self.alert.acknowledged)

    def test_catalog_has_valid_composite_foreign_keys_and_always_triggers(self):
        with connection.cursor() as cursor:
            cursor.execute("SELECT conname, convalidated FROM pg_constraint WHERE conname LIKE 'inc_%%_scope_fk'")
            constraints = cursor.fetchall()
            self.assertEqual({name for name, _ in constraints}, {
                "inc_creator_scope_fk", "inc_assignee_scope_fk", "inc_note_incident_scope_fk", "inc_note_author_scope_fk",
                "inc_activity_incident_scope_fk", "inc_activity_actor_scope_fk", "inc_activity_previous_scope_fk",
                "inc_activity_assignee_scope_fk", "inc_activity_alert_scope_fk", "inc_activity_note_scope_fk",
                "inc_link_incident_scope_fk", "inc_link_alert_scope_fk", "inc_link_activity_scope_fk",
            })
            self.assertTrue(all(valid for _, valid in constraints))
            cursor.execute("SELECT tgname, tgenabled FROM pg_trigger WHERE tgname LIKE 'inc_%%' AND NOT tgisinternal")
            triggers = cursor.fetchall()
            self.assertGreaterEqual(len(triggers), 9)
            self.assertTrue(all(enabled == 'A' for _, enabled in triggers))

    def test_both_organizations_all_writer_roles_and_readonly_superuser(self):
        for org, member, rule in [(self.org, self.member, self.rule), (self.other, self.other_member, self.other_rule)]:
            for role in ["owner", "admin", "analyst"]:
                member.role = role
                member.save(update_fields=["role"])
                alert = AlertHistory.objects.create(organization=org, alert_rule=rule, event_count=1)
                incident = self.make_incident(alert, organization=org, member=member)
                self.assertEqual(incident.organization_id, org.pk)
            member.role = "readonly"
            member.save(update_fields=["role"])
            get_user_model().objects.filter(pk=member.user_id).update(is_superuser=True)
            alert = AlertHistory.objects.create(organization=org, alert_rule=rule, event_count=1)
            self.reject(lambda: self.make_incident(alert, organization=org, member=member))

    def test_valid_assignment_can_later_be_revoked_without_rewriting_history(self):
        target = OrganizationMember.objects.create(organization=self.org, user=self.other_user, role="analyst")
        with transaction.atomic():
            Incident.objects.filter(pk=self.incident.pk).update(version=2, assignee_member=target, updated_at=timezone.now())
            IncidentActivity.objects.create(organization=self.org, incident=self.incident, actor_member=self.member,
                actor_user_id_snapshot=self.user.pk, actor_role_snapshot="owner", sequence=2,
                kind="assignment_changed", new_assignee=target)
        target.is_active = False
        target.role = "readonly"
        target.save(update_fields=["is_active", "role"])
        target.delete()
        self.incident.refresh_from_db()
        self.assertEqual(self.incident.assignee_member_id, target.pk)
        self.assertEqual(IncidentActivity.objects.get(incident=self.incident, sequence=2).new_assignee_id, target.pk)

    def test_choices_uuid_timestamps_and_payload_failures_are_atomic(self):
        for fields in [dict(severity="unknown"), dict(status="unknown"), dict(title="  "),
                       dict(title=" padded "), dict(description="x"*20001), dict(id=uuid.uuid1())]:
            def invalid_creation():
                attrs = dict(organization=self.org, title="Initial", severity="low", created_by_member=self.member)
                attrs.update(fields)
                Incident.objects.create(**attrs)
            self.reject(invalid_creation)
        self.reject(lambda: Incident.objects.filter(pk=self.incident.pk).update(status="closed", version=2))
        self.reject(lambda: IncidentActivity.objects.create(organization=self.org, incident=self.incident,
            actor_member=self.member, actor_user_id_snapshot=self.other_user.pk, actor_role_snapshot="owner",
            kind="note_added", sequence=2))
        with self.assertRaises(IntegrityError), transaction.atomic(), connection.cursor() as cursor:
            cursor.execute("UPDATE incidents_incident SET version=2, updated_at='infinity' WHERE id=%s", [self.incident.pk])
        self.assertEqual(Incident.objects.count(), 1)
        self.assertEqual(IncidentActivity.objects.count(), 1)

    def test_same_tenant_different_case_note_and_activity_binding_rejected(self):
        second_alert = AlertHistory.objects.create(organization=self.org, alert_rule=self.rule, event_count=1)
        second = self.make_incident(second_alert)
        note = self.add_comment()
        def attach_foreign_case_note():
            Incident.objects.filter(pk=second.pk).update(version=2, updated_at=timezone.now())
            IncidentActivity.objects.create(organization=self.org, incident=second, actor_member=self.member,
                actor_user_id_snapshot=self.user.pk, actor_role_snapshot="owner", kind="note_added", sequence=2, note=note)
        self.reject(attach_foreign_case_note)
        def attach_wrong_activity():
            alert = AlertHistory.objects.create(organization=self.org, alert_rule=self.rule, event_count=1)
            IncidentAlert.objects.create(organization=self.org, incident=second, alert=alert,
                activity=IncidentActivity.objects.get(incident=self.incident, sequence=2))
        self.reject(attach_wrong_activity)

    def test_database_foreign_keys_reject_parent_raw_deletion(self):
        for model, pk in [(Organization,self.org.pk), (OrganizationMember,self.member.pk), (AlertHistory,self.alert.pk), (get_user_model(),self.user.pk)]:
            with self.subTest(model=model.__name__):
                def remove():
                    with connection.cursor() as cursor:
                        cursor.execute(f'DELETE FROM "{model._meta.db_table}" WHERE id=%s', [pk])
                self.reject(remove)

    def test_first_history_reference_cannot_race_membership_identity_change(self):
        old_user = get_user_model().objects.create_user(username="identity-before", email="before@example.invalid")
        new_user = get_user_model().objects.create_user(username="identity-after", email="after@example.invalid")
        member = OrganizationMember.objects.create(organization=self.org, user=old_user, role="analyst")
        alert = AlertHistory.objects.create(organization=self.org, alert_rule=self.rule, event_count=1)
        changed, allow_commit, writer_done = threading.Event(), threading.Event(), threading.Event()
        def change_identity():
            close_old_connections()
            try:
                with transaction.atomic():
                    OrganizationMember.objects.filter(pk=member.pk).update(user_id=new_user.pk)
                    changed.set()
                    if not allow_commit.wait(timeout=15): raise TimeoutError("identity test release")
            finally: close_old_connections()
        def write_history():
            close_old_connections()
            try:
                if not changed.wait(timeout=15): raise TimeoutError("identity test setup")
                try: self.make_incident(alert, member=member)
                except IntegrityError: pass
            finally:
                writer_done.set()
                close_old_connections()
        with ThreadPoolExecutor(max_workers=2) as pool:
            changer = pool.submit(change_identity)
            writer = pool.submit(write_history)
            try:
                self.assertTrue(changed.wait(timeout=15))
                writer_done.wait(timeout=1)
            finally: allow_commit.set()
            changer.result(timeout=15)
            writer.result(timeout=15)
        self.assertFalse(IncidentActivity.objects.filter(actor_member=member).exclude(actor_user_id_snapshot=new_user.pk).exists())

    def _write_content_with_note(self, column, value):
        with transaction.atomic():
            current = Incident.objects.get(pk=self.incident.pk)
            note = IncidentNote.objects.create(organization=self.org, incident=current,
                author_member=self.member, purpose="comment", body="Synthetic integrity regression")
            with connection.cursor() as cursor:
                cursor.execute(f'UPDATE incidents_incident SET "{column}"=%s, version=%s, updated_at=%s WHERE id=%s',
                    [value, current.version + 1, timezone.now(), current.pk])
            IncidentActivity.objects.create(organization=self.org, incident=current,
                actor_member=self.member, actor_user_id_snapshot=self.user.pk, actor_role_snapshot="owner",
                sequence=current.version + 1, kind="note_added", note=note)

    def _assert_creation_content_immutable(self, column, value):
        before = Incident.objects.filter(pk=self.incident.pk).values().get()
        with self.assertRaises(IntegrityError) as caught:
            self._write_content_with_note(column, value)
        self.assertEqual(caught.exception.__cause__.diag.constraint_name, "inc_incident_content")
        self.assertEqual(Incident.objects.filter(pk=self.incident.pk).values().get(), before)
        self.assertEqual(IncidentActivity.objects.filter(incident=self.incident).count(), 1)
        self.assertFalse(IncidentNote.objects.filter(incident=self.incident).exists())

    def test_title_is_creation_only_even_with_an_unrelated_valid_activity(self):
        self._assert_creation_content_immutable("title", "Rewritten investigation")

    def test_description_is_creation_only_even_with_an_unrelated_valid_activity(self):
        self._assert_creation_content_immutable("description", "Rewritten description")

    def test_severity_is_creation_only_even_with_an_unrelated_valid_activity(self):
        self._assert_creation_content_immutable("severity", "critical")

    def _write_status_record(self, from_status, to_status, purpose):
        with transaction.atomic():
            current = Incident.objects.get(pk=self.incident.pk)
            now = timezone.now()
            note = IncidentNote.objects.create(organization=self.org, incident=current,
                author_member=self.member, purpose=purpose, body="Synthetic transition reason") if purpose else None
            resolved_at = (current.resolved_at or now) if to_status == "closed" else now if to_status == "resolved" else None
            Incident.objects.filter(pk=current.pk).update(version=current.version + 1, status=to_status,
                updated_at=now, resolved_at=resolved_at, closed_at=now if to_status == "closed" else None)
            IncidentActivity.objects.create(organization=self.org, incident=current, actor_member=self.member,
                actor_user_id_snapshot=self.user.pk, actor_role_snapshot="owner", sequence=current.version + 1,
                kind="status_changed", from_status=from_status, to_status=to_status, note=note)

    def test_first_transition_cannot_claim_an_unrecorded_investigating_state(self):
        before = Incident.objects.filter(pk=self.incident.pk).values().get()
        with self.assertRaises(IntegrityError) as caught:
            self._write_status_record("investigating", "resolved", "resolution")
        self.assertEqual(caught.exception.__cause__.diag.constraint_name, "inc_ledger_status_chain")
        self.assertEqual(Incident.objects.filter(pk=self.incident.pk).values().get(), before)
        self.assertEqual(IncidentActivity.objects.filter(incident=self.incident).count(), 1)
        self.assertFalse(IncidentNote.objects.filter(incident=self.incident).exists())

    def test_interior_status_discontinuity_is_rejected_even_when_latest_edge_matches(self):
        self._write_status_record("new", "investigating", None)
        self._write_content_with_note("title", self.incident.title)
        before = Incident.objects.filter(pk=self.incident.pk).values().get()
        with self.assertRaises(IntegrityError) as caught, transaction.atomic():
            self._write_status_record("resolved", "closed", "closure")
            self._write_status_record("closed", "investigating", "reopen_reason")
        self.assertEqual(caught.exception.__cause__.diag.constraint_name, "inc_ledger_status_chain")
        self.assertEqual(Incident.objects.filter(pk=self.incident.pk).values().get(), before)
        self.assertEqual(IncidentActivity.objects.filter(incident=self.incident).count(), 3)
        self.assertEqual(IncidentNote.objects.filter(incident=self.incident).count(), 1)

    def test_all_approved_status_edges_and_interleaved_comments_remain_valid(self):
        self._write_status_record("new", "investigating", None)
        self._write_content_with_note("title", self.incident.title)
        for start, end, purpose in [
            ("investigating", "resolved", "resolution"),
            ("resolved", "investigating", "reopen_reason"),
            ("investigating", "resolved", "resolution"),
            ("resolved", "closed", "closure"),
            ("closed", "investigating", "reopen_reason"),
        ]:
            self._write_status_record(start, end, purpose)
        self.incident.refresh_from_db()
        self.assertEqual((self.incident.status, self.incident.version), ("investigating", 8))
        self.assertEqual((self.incident.resolved_at, self.incident.closed_at), (None, None))
        self.assertEqual((self.incident.title, self.incident.description, self.incident.severity),
            ("Synthetic investigation", "No real evidence", "high"))
        self.assertEqual(list(IncidentActivity.objects.filter(incident=self.incident).order_by("sequence").values_list("sequence", flat=True)), list(range(1, 9)))
        self.assertEqual(IncidentNote.objects.filter(incident=self.incident).count(), 6)

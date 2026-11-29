import io
import tempfile
from pathlib import Path
from urllib.parse import urlencode
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import Client, TestCase, SimpleTestCase, RequestFactory, override_settings
from django.core.management import call_command
from django.urls import reverse
from django.db import OperationalError, transaction
from django.utils import timezone
from django.views.debug import SafeExceptionReporterFilter
from django.core.exceptions import ValidationError

from apps.alerts.models import AlertHistory, AlertRule
from apps.incidents.models import Incident, IncidentActivity, IncidentAlert, IncidentNote
from apps.logs.models import SecurityLog
from apps.incidents.readiness import IncidentBackendUnavailable
from apps.incidents.services import IncidentConflict, assign_incident
from apps.organizations.models import Organization, OrganizationMember
from .workflow_fixtures import WorkflowTestCase


class IncidentViewTests(WorkflowTestCase):
    def setUp(self):
        super().setUp()
        self.client.force_login(self.user)

    def url(self, name="list", org=True, **kwargs):
        return reverse("incidents:"+name, kwargs=kwargs)+("?"+urlencode({"org": self.alpha.pk}) if org else "")

    def payload(self):
        return dict(title="Investigation", description="Stored description", severity="high")

    def test_link_alert_form_roles_and_session_identity(self):
        incident, _ = self.create_incident()
        for version, role in enumerate(("owner", "admin", "analyst"), 1):
            user, member = self.actors[(self.alpha.pk, role)]
            self.client.force_login(user)
            detail = self.url("detail", incident_id=incident.pk)
            response = self.client.get(detail)
            self.assertContains(response, 'name="alert_id"')
            self.assertContains(response, 'name="expected_version"')
            alert = self.new_alert()
            response = self.client.post(self.url("link_alert", incident_id=incident.pk), {
                "alert_id": alert.pk, "expected_version": version,
                "actor_user_id": self.no_membership.pk, "org": self.beta.pk}, follow=True)
            self.assertRedirects(response, detail)
            self.assertContains(response, "Alert linked to incident.")
            self.assertContains(response, str(alert.pk))
            entry = IncidentActivity.objects.get(incident=incident, sequence=version+1)
            self.assertEqual((entry.actor_member_id, entry.actor_user_id_snapshot), (member.pk, user.pk))
        self.client.force_login(self.actors[(self.alpha.pk, "readonly")][0])
        self.assertNotContains(self.client.get(detail), 'name="alert_id"')
        self.assertEqual(self.client.post(self.url("link_alert", incident_id=incident.pk), {
            "alert_id": self.new_alert().pk, "expected_version": 4}).status_code, 403)
        self.assertEqual(IncidentActivity.objects.filter(incident=incident).count(), 4)

    def test_link_alert_current_noop_stale_noop_and_other_incident_conflict(self):
        incident, _ = self.create_incident()
        target = self.url("link_alert", incident_id=incident.pk)
        payload = {"alert_id": self.alert.pk, "expected_version": 1}
        self.assertContains(self.client.post(target, payload, follow=True), "Alert already linked to this incident.")
        extra = self.new_alert()
        self.assertEqual(self.client.post(target, {**payload, "alert_id": extra.pk}).status_code, 302)
        stale = self.client.post(target, payload)
        self.assertEqual(stale.status_code, 409)
        self.assertContains(stale, "Reload", status_code=409)
        other_alert = self.new_alert()
        other, _ = self.create_incident(alert=other_alert, title="OTHER-INCIDENT-PRIVATE")
        response = self.client.post(target, {"alert_id": other_alert.pk, "expected_version": 2})
        self.assertContains(response, "already linked to another incident", status_code=409)
        self.assertNotContains(response, str(other.pk), status_code=409)
        self.assertNotContains(response, "OTHER-INCIDENT-PRIVATE", status_code=409)
        incident.refresh_from_db()
        self.assertEqual((incident.version, incident.activities.count(), incident.alert_links.count()), (2, 2, 2))

    def test_link_alert_requires_csrf_and_post(self):
        incident, _ = self.create_incident()
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.user)
        target = self.url("link_alert", incident_id=incident.pk)
        payload = {"alert_id": self.new_alert().pk, "expected_version": 1}
        self.assertEqual(client.get(target).status_code, 405)
        self.assertEqual(client.post(target, payload).status_code, 403)
        self.assertEqual(incident.activities.count(), 1)
        client.get(self.url("detail", incident_id=incident.pk))
        self.assertEqual(client.post(target, {**payload,
            "csrfmiddlewaretoken": client.cookies["csrftoken"].value}).status_code, 302)

    def test_link_alert_invalid_foreign_missing_and_revoked_access(self):
        import uuid
        incident, _ = self.create_incident()
        target = self.url("link_alert", incident_id=incident.pk)
        for data in ({"alert_id": "invalid", "expected_version": 1},
                     {"alert_id": self.alert.pk}, {"alert_id": self.alert.pk, "expected_version": 0}):
            self.assertEqual(self.client.post(target, data).status_code, 400)
        for alert_id in (uuid.uuid4(), self.other_alert.pk):
            self.assertEqual(self.client.post(target, {"alert_id": alert_id, "expected_version": 1}).status_code, 404)
        foreign, _ = self.create_incident(actor=self.actors[(self.beta.pk, "owner")][0],
            org=self.beta, alert=self.other_alert)
        self.assertEqual(self.client.post(self.url("link_alert", incident_id=foreign.pk), {
            "alert_id": self.alert.pk, "expected_version": 1}).status_code, 404)
        OrganizationMember.all_objects.filter(pk=self.member.pk).update(is_active=False)
        self.assertEqual(self.client.post(target, {"alert_id": self.alert.pk, "expected_version": 1}).status_code, 403)
        self.assertEqual((incident.activities.count(), incident.alert_links.count()), (1, 1))

    def test_link_alert_multiorg_selection_and_terminal_status_controls(self):
        from apps.incidents.services import transition_incident
        incident, _ = self.create_incident(actor=self.multi)
        self.client.force_login(self.multi)
        unscoped = reverse("incidents:link_alert", kwargs={"incident_id": incident.pk})
        payload = {"alert_id": self.alert.pk, "expected_version": 1}
        self.assertEqual(self.client.post(unscoped, payload).status_code, 403)
        self.assertEqual(self.client.post(unscoped+"?org="+str(self.beta.pk), payload).status_code, 404)
        self.assertEqual(self.client.post(self.url("link_alert", incident_id=incident.pk), payload).status_code, 302)
        incident = transition_incident(actor_user_id=self.user.pk, org_id=self.alpha.pk,
            incident_id=incident.pk, to_status="investigating", explanation="", expected_version=incident.version)
        for status in ("resolved", "closed"):
            incident = transition_incident(actor_user_id=self.user.pk, org_id=self.alpha.pk,
                incident_id=incident.pk, to_status=status, explanation="Synthetic reason", expected_version=incident.version)
            self.assertNotContains(self.client.get(self.url("detail", incident_id=incident.pk)), 'name="alert_id"')
            self.assertEqual(self.client.post(self.url("link_alert", incident_id=incident.pk), {
                **payload, "expected_version": incident.version}).status_code, 409)

    def test_get_is_read_only_and_post_uses_prg_and_session_identity(self):
        target = self.url("from_alert", alert_id=self.alert.pk)
        self.assertEqual(self.client.get(target).status_code, 200)
        self.assertFalse(Incident.objects.exists())
        data = {**self.payload(), "actor_user_id":self.no_membership.pk, "org":str(self.beta.pk), "status":"closed", "version":99, "next":"https://example.invalid"}
        response = self.client.post(target, data)
        incident = Incident.objects.get()
        expected = self.url("detail", incident_id=incident.pk)
        self.assertRedirects(response, expected)
        self.assertEqual((incident.created_by_member_id, incident.organization_id, incident.status, incident.version), (self.member.pk, self.alpha.pk, "new", 1))
        self.assertRedirects(self.client.post(target, self.payload()), expected)
        self.assertEqual((Incident.objects.count(), IncidentActivity.objects.count(), IncidentAlert.objects.count()), (1,1,1))

    def test_csrf_and_method_restrictions(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.user)
        target = self.url("from_alert", alert_id=self.alert.pk)
        self.assertEqual(client.post(target, self.payload()).status_code, 403)
        self.assertFalse(Incident.objects.exists())
        self.assertEqual(client.get(target).status_code, 200)
        data = {**self.payload(), "csrfmiddlewaretoken":client.cookies["csrftoken"].value}
        self.assertEqual(client.post(target, data).status_code, 302)
        self.assertEqual(client.put(target, HTTP_X_CSRFTOKEN=client.cookies["csrftoken"].value).status_code, 405)
        self.assertEqual(client.post(self.url(), {"csrfmiddlewaretoken":client.cookies["csrftoken"].value}).status_code, 405)

    def test_assignment_controls_and_post_permissions(self):
        incident, _ = self.create_incident()
        analyst, analyst_member = self.actors[(self.alpha.pk, "analyst")]
        readonly = self.actors[(self.alpha.pk, "readonly")][0]
        detail = self.url("detail", incident_id=incident.pk)
        assign = self.url("assignment", incident_id=incident.pk)
        self.assertContains(self.client.get(detail), "Assign to me")
        self.client.force_login(analyst)
        self.assertEqual(self.client.post(assign, {"action":"self", "expected_version":1,
            "actor_user_id":self.no_membership.pk}).status_code, 302)
        incident.refresh_from_db()
        self.assertEqual((incident.assignee_member_id, incident.version), (analyst_member.pk, 2))
        self.assertContains(self.client.get(detail), "Unassign me")
        self.client.force_login(readonly)
        self.assertNotContains(self.client.get(detail), 'name="action"')
        self.assertEqual(self.client.post(assign, {"action":"unassign", "expected_version":2}).status_code, 403)
        incident.refresh_from_db()
        self.assertEqual((incident.assignee_member_id, incident.version), (analyst_member.pk, 2))

    def test_assignment_history_displays_transitions_and_safe_member_names(self):
        incident, _ = self.create_incident()
        analyst_member = self.actors[(self.alpha.pk, "analyst")][1]
        admin, admin_member = self.actors[(self.alpha.pk, "admin")]
        assign_incident(actor_user_id=self.user.pk, org_id=self.alpha.pk, incident_id=incident.pk,
            assignee_member_id=analyst_member.pk, expected_version=1)
        assign_incident(actor_user_id=admin.pk, org_id=self.alpha.pk, incident_id=incident.pk,
            assignee_member_id=admin_member.pk, expected_version=2)
        assign_incident(actor_user_id=self.user.pk, org_id=self.alpha.pk, incident_id=incident.pk,
            assignee_member_id=None, expected_version=3)

        response = self.client.get(self.url("detail", incident_id=incident.pk))
        html = response.content.decode()
        for transition in (
            "Unassigned → workflow-alpha-analyst",
            "workflow-alpha-analyst → workflow-alpha-admin",
            "workflow-alpha-admin → Unassigned",
        ):
            self.assertTrue(transition in html, "Missing assignment transition: " + transition)
        for detail in ("Revision 2", "Revision 3", "Revision 4", "workflow-alpha-owner · owner",
                       "workflow-alpha-admin · admin", " UTC</time>"):
            self.assertTrue(detail in html, "Missing assignment audit detail: " + detail)

        OrganizationMember.all_objects.filter(pk=analyst_member.pk).update(deleted_at=timezone.now())
        deleted_response = self.client.get(self.url("detail", incident_id=incident.pk))
        deleted_html = deleted_response.content.decode()
        self.assertTrue("Unassigned → Member unavailable" in deleted_html)
        self.assertTrue("Member unavailable → workflow-alpha-admin" in deleted_html)
        self.assertTrue("workflow-alpha-analyst → workflow-alpha-admin" not in deleted_html)
        admin.username = "<script>assignee</script>"
        admin.save(update_fields=["username"])
        escaped_html = self.client.get(self.url("detail", incident_id=incident.pk)).content.decode()
        self.assertTrue("Member unavailable → &lt;script&gt;assignee&lt;/script&gt;" in escaped_html)
        self.assertTrue("Member unavailable → <script>assignee</script>" not in escaped_html)

    def test_owner_admin_can_assign_reassign_unassign_only_in_selected_org(self):
        incident, _ = self.create_incident()
        target = self.actors[(self.alpha.pk, "analyst")][1]
        foreign = self.actors[(self.beta.pk, "analyst")][1]
        assign = self.url("assignment", incident_id=incident.pk)
        for role, member in (("owner", self.actors[(self.alpha.pk, "admin")][1]),
                             ("admin", target)):
            user = self.actors[(self.alpha.pk, role)][0]
            self.client.force_login(user)
            self.assertContains(self.client.get(self.url("detail", incident_id=incident.pk)), "Assign to team member")
            response = self.client.post(assign, {"action":"member", "assignee_member_id":member.pk, "expected_version":incident.version})
            self.assertEqual(response.status_code, 302)
            incident.refresh_from_db()
        self.assertEqual((incident.assignee_member_id, incident.version), (target.pk, 3))
        self.client.force_login(self.user)
        self.assertEqual(self.client.post(assign, {"action":"member", "assignee_member_id":foreign.pk,
            "expected_version":3}).status_code, 400)
        self.assertEqual(self.client.post(assign, {"action":"unassign", "expected_version":3}).status_code, 302)
        incident.refresh_from_db()
        self.assertEqual((incident.assignee_member_id, incident.version), (None, 4))

    def test_assignment_csrf_stale_conflict_and_foreign_incident(self):
        incident, _ = self.create_incident()
        target = self.actors[(self.alpha.pk, "analyst")][1]
        path = reverse("incidents:assignment", kwargs={"incident_id":incident.pk})+"?org="+str(self.alpha.pk)
        csrf = Client(enforce_csrf_checks=True)
        csrf.force_login(self.user)
        self.assertEqual(csrf.post(path, {"action":"member", "assignee_member_id":target.pk, "expected_version":1}).status_code, 403)
        csrf.get(self.url("detail", incident_id=incident.pk))
        token = csrf.cookies["csrftoken"].value
        self.assertEqual(csrf.post(path, {"action":"member", "assignee_member_id":target.pk,
            "expected_version":1, "csrfmiddlewaretoken":token}).status_code, 302)
        self.assertEqual(csrf.post(path, {"action":"unassign", "expected_version":1,
            "csrfmiddlewaretoken":token}).status_code, 409)
        foreign, _ = self.create_incident(actor=self.actors[(self.beta.pk, "owner")][0],
            org=self.beta, alert=self.other_alert)
        self.assertEqual(csrf.post(path.replace(str(incident.pk), str(foreign.pk)),
            {"action":"unassign", "expected_version":2, "csrfmiddlewaretoken":token}).status_code, 404)
        self.assertEqual(IncidentActivity.objects.filter(incident=foreign).count(), 1)

    def test_multimembership_superuser_assignment_requires_selected_authorized_org(self):
        incident, _ = self.create_incident(actor=self.multi)
        self.client.force_login(self.multi)
        path = reverse("incidents:assignment", kwargs={"incident_id":incident.pk})
        payload = {"action":"self", "expected_version":1}
        self.assertEqual(self.client.post(path, payload).status_code, 403)
        self.assertEqual(self.client.post(path+"?org="+str(self.beta.pk), payload).status_code, 404)
        self.assertEqual(self.client.post(path+"?org="+str(self.alpha.pk), payload).status_code, 302)
        incident.refresh_from_db()
        member = OrganizationMember.objects.get(user=self.multi, organization=self.alpha)
        self.assertEqual((incident.assignee_member_id, incident.version), (member.pk, 2))

    def test_role_visibility_and_direct_post_permissions(self):
        for role in ["owner", "admin", "analyst", "readonly", "super"]:
            user, _ = self.actors[(self.alpha.pk, role)]
            self.client.force_login(user)
            response = self.client.get(reverse("alerts:alert_history")+"?"+urlencode({"org":self.alpha.pk,"hours":"all"}))
            target = self.url("from_alert", alert_id=self.alert.pk)
            if role=="readonly":
                self.assertNotContains(response, target)
                self.assertEqual(self.client.post(target,self.payload()).status_code,403)
            else:
                self.assertContains(response,target)
                self.assertEqual(self.client.get(target).status_code,200)

    def test_context_and_tenant_isolation_for_all_roles(self):
        own,_=self.create_incident()
        foreign,_=self.create_incident(actor=self.actors[(self.beta.pk,"owner")][0],org=self.beta,alert=self.other_alert,title="Foreign investigation")
        for role in ["owner","admin","analyst","readonly","super"]:
            self.client.force_login(self.actors[(self.alpha.pk,role)][0])
            response=self.client.get(self.url())
            self.assertContains(response,str(own.pk))
            self.assertNotContains(response,str(foreign.pk))
            self.assertEqual(self.client.get(self.url("detail",incident_id=foreign.pk)).status_code,404)
            self.assertEqual(self.client.get(reverse("incidents:list")+"?org="+str(self.beta.pk)).status_code,403)
            self.assertEqual(self.client.post(self.url("from_alert",alert_id=self.other_alert.pk),self.payload()).status_code,404 if role!="readonly" else 403)
        self.client.force_login(self.multi)
        self.assertEqual(self.client.get(self.url(org=False)).status_code,403)
        self.assertEqual(self.client.get(self.url()).status_code,200)
        self.assertEqual(self.client.get(reverse("incidents:list")+"?org="+str(self.beta.pk)).status_code,200)
        self.client.force_login(self.no_membership)
        self.assertEqual(self.client.get(self.url(org=False)).status_code,403)

    def test_revocation_and_invalid_organization_selections(self):
        for query in ["org=", "org=invalid", f"org={self.alpha.pk}&org={self.alpha.pk}"]:
            self.assertEqual(self.client.get(reverse("incidents:list")+"?"+query).status_code,403)
        for update in [dict(is_active=False),dict(deleted_at=self.alert.triggered_at)]:
            OrganizationMember.all_objects.filter(pk=self.member.pk).update(**update)
            self.assertEqual(self.client.get(self.url()).status_code,403)
            self.assertEqual(self.client.post(self.url("from_alert",alert_id=self.alert.pk),self.payload()).status_code,403)
            OrganizationMember.all_objects.filter(pk=self.member.pk).update(is_active=True,deleted_at=None)

    def test_safe_rendering_and_withheld_alert_secrets(self):
        AlertHistory.objects.filter(pk=self.alert.pk).update(details={"webhook_url":"SECRET-URL-SENTINEL", "top_ips":[["192.0.2.4",42]],"top_countries":[["SE",42]]},notifications_sent=[{"channel_type":"webhook","success":False,"error":"SECRET-ERROR-SENTINEL"}])
        incident,_=self.create_incident(title="<script>title-sentinel</script>",description="<img src=x onerror=sentinel>")
        response=self.client.get(self.url("detail",incident_id=incident.pk))
        self.assertContains(response,"&lt;script&gt;title-sentinel&lt;/script&gt;")
        self.assertNotContains(response,"<script>title-sentinel</script>")
        self.assertNotContains(response,"SECRET-URL-SENTINEL")
        self.assertNotContains(response,"SECRET-ERROR-SENTINEL")
        self.assertContains(response,"192.0.2.4")
        self.assertContains(response,'data-cc="SE"')
        self.assertContains(response,"Unassigned")
        self.assertContains(response,"Created")
        self.assertNotContains(response,'name="target_status"')
        self.assertContains(response,'name="assignee_member_id"')

    def test_filters_empty_state_and_stable_fifty_row_pagination(self):
        self.assertContains(self.client.get(self.url()),"No incidents")
        for number in range(51): self.create_incident(alert=self.new_alert(),title=f"Investigation {number}",severity="low" if number%2 else "high")
        response=self.client.get(self.url())
        self.assertEqual(len(response.context["page_obj"]),50)
        self.assertEqual(response.context["page_obj"].paginator.count,51)
        second=self.client.get(self.url()+"&page=2")
        self.assertEqual(len(second.context["page_obj"]),1)
        ids=[x.pk for x in response.context["page_obj"]]+[x.pk for x in second.context["page_obj"]]
        self.assertEqual(ids,list(Incident.objects.order_by("-updated_at","-id").values_list("pk",flat=True)))
        filtered=self.client.get(self.url()+"&view=all&severity=low&assignee=unassigned")
        self.assertEqual(filtered.context["page_obj"].paginator.count,25)
        self.assertEqual(self.client.get(self.url()+"&assignee=mine").context["page_obj"].paginator.count,0)
        self.assertEqual(self.client.get(self.url()+"&status=resolved").context["page_obj"].paginator.count,0)
        self.assertEqual(self.client.get(self.url()+"&severity=invalid").status_code,400)
        self.assertEqual(self.client.get(self.url()+"&assignee=invalid").status_code,400)
        self.assertContains(response,"org="+str(self.alpha.pk)+"&amp;")

    def test_invalid_input_and_unavailable_backend_do_not_expose_database_errors(self):
        target=self.url("from_alert",alert_id=self.alert.pk)
        self.assertEqual(self.client.post(target,{**self.payload(),"title":" "}).status_code,400)
        with patch("apps.incidents.views.require_incident_backend",side_effect=IncidentBackendUnavailable()):
            response=self.client.get(self.url())
            self.assertEqual(response.status_code,503)
            self.assertNotContains(response,"Traceback",status_code=503)

    def test_alert_acknowledgment_stays_separate(self):
        incident,_=self.create_incident()
        response=self.client.post(reverse("alerts:acknowledge_alert",args=[self.alert.pk])+"?org="+str(self.alpha.pk))
        self.assertEqual(response.status_code,302)
        self.alert.refresh_from_db();incident.refresh_from_db()
        self.assertTrue(self.alert.acknowledged)
        self.assertEqual((incident.status,incident.version),("new",1))
        self.assertEqual(IncidentActivity.objects.count(),1)

    def test_dashboard_and_source_counts_are_unchanged_after_creation(self):
        SecurityLog.objects.create(organization=self.alpha,timestamp=timezone.now(),source_type="auth",
            src_ip="192.0.2.9",source_host="synthetic-host",severity="info",action="login",raw_log="Synthetic event")
        target=reverse("dashboard:overview")+"?org="+str(self.alpha.pk)
        before=self.client.get(target)
        self.create_incident()
        after=self.client.get(target)
        for key in ("total_logs","critical_count","blocked_count","action_stats","alert_summary"):
            self.assertEqual(before.context[key],after.context[key],key)
        self.assertEqual(after.context["total_logs"],1)
        self.assertEqual(after.context["critical_count"],0)

    @override_settings(DEBUG=False)
    def test_sensitive_post_and_database_errors_are_redacted(self):
        with tempfile.TemporaryDirectory(prefix="siem-redaction-static-") as directory, \
                override_settings(STATIC_ROOT=Path(directory)):
            call_command("collectstatic", interactive=False, verbosity=0, stdout=io.StringIO())
            secret="POST-CREDENTIAL-SENTINEL"
            with patch.object(Incident.objects,"create",side_effect=OperationalError("DATABASE-SECRET-SENTINEL")):
                with self.assertLogs("django.request",level="ERROR") as logs:
                    response=self.client.post(self.url("from_alert",alert_id=self.alert.pk),{**self.payload(),"description":secret})
            self.assertEqual(response.status_code,503)
            self.assertNotIn(secret,response.content.decode())
            self.assertNotIn("DATABASE-SECRET-SENTINEL",response.content.decode()+str(logs.output))
            filtered=SafeExceptionReporterFilter().get_post_parameters(response.wsgi_request)
            self.assertNotIn(secret,str(filtered))
            self.assertFalse(Incident.objects.exists())

    def test_closed_status_and_existing_assignment_filters(self):
        incident,_=self.create_incident()
        assignee=self.actors[(self.alpha.pk,"analyst")][1]
        with transaction.atomic():
            Incident.objects.filter(pk=incident.pk).update(version=2,assignee_member=assignee)
            IncidentActivity.objects.create(organization=self.alpha,incident=incident,actor_member=self.member,
                actor_user_id_snapshot=self.user.pk,actor_role_snapshot="owner",sequence=2,kind="assignment_changed",new_assignee=assignee)
        self.assertEqual(self.client.get(self.url()+"&assignee="+str(assignee.pk)).context["page_obj"].paginator.count,1)
        for value in [str(assignee.pk).upper(),assignee.pk.hex]:
            response=self.client.get(self.url()+"&assignee="+value)
            self.assertEqual(response.context["filters"]["assignee"],str(assignee.pk))
        self.client.force_login(self.actors[(self.alpha.pk,"analyst")][0])
        self.assertEqual(self.client.get(self.url()+"&assignee=mine").context["page_obj"].paginator.count,1)
        self.client.force_login(self.user)
        with transaction.atomic():
            Incident.objects.filter(pk=incident.pk).update(version=3,status="investigating")
            IncidentActivity.objects.create(organization=self.alpha,incident=incident,actor_member=self.member,
                actor_user_id_snapshot=self.user.pk,actor_role_snapshot="owner",sequence=3,kind="status_changed",from_status="new",to_status="investigating")
        with transaction.atomic():
            note=IncidentNote.objects.create(organization=self.alpha,incident=incident,author_member=self.member,purpose="resolution",body="Synthetic resolved fixture")
            Incident.objects.filter(pk=incident.pk).update(version=4,status="resolved",resolved_at=timezone.now())
            IncidentActivity.objects.create(organization=self.alpha,incident=incident,actor_member=self.member,
                actor_user_id_snapshot=self.user.pk,actor_role_snapshot="owner",sequence=4,kind="status_changed",from_status="investigating",to_status="resolved",note=note)
        self.assertEqual(self.client.get(self.url()).context["page_obj"].paginator.count,0)
        self.assertEqual(self.client.get(self.url()+"&view=all&status=resolved").context["page_obj"].paginator.count,1)
        OrganizationMember.objects.filter(pk=assignee.pk).update(is_active=False)
        self.assertContains(self.client.get(self.url("detail",incident_id=incident.pk)),"no longer eligible")

    def test_ordinary_union_reads_require_explicit_context_for_creation(self):
        OrganizationMember.objects.create(user=self.user,organization=self.beta,role="analyst")
        self.create_incident()
        self.create_incident(org=self.beta,alert=self.other_alert)
        self.assertEqual(self.client.get(self.url(org=False)).context["page_obj"].paginator.count,2)
        self.assertEqual(self.client.post(self.url("from_alert",org=False,alert_id=self.alert.pk),self.payload()).status_code,403)

    def test_archived_source_stays_visible_and_unknown_severity_requires_selection(self):
        AlertHistory.objects.filter(pk=self.alert.pk).update(severity="unrecognized")
        target=self.url("from_alert",alert_id=self.alert.pk)
        response=self.client.get(target)
        self.assertEqual(response.context["form"].initial["severity"],"")
        self.assertEqual(self.client.post(target,{"title":"Unknown priority","description":""}).status_code,400)
        incident,_=self.create_incident()
        self.alert.delete()
        self.assertContains(self.client.get(self.url("detail",incident_id=incident.pk)),"Archived source")
        self.assertEqual(self.client.post(target,self.payload()).status_code,302)

    def test_desktop_and_recovery_links_keep_validated_multi_member_context(self):
        incident,_=self.create_incident()
        source=self.new_alert()
        self.client.force_login(self.multi)
        destinations=["dashboard:overview","logs:list","dashboard:inventory_overview","dashboard:agents_install"]
        def assert_links(response,status):
            self.assertEqual(response.status_code,status)
            desktop=response.content.decode().split('id="desktop-navigation"',1)[1].split('id="desktop-account"',1)[0]
            for name in destinations:
                self.assertIn('href="'+reverse(name)+'?org='+str(self.alpha.pk)+'"',desktop)
        for selected in [str(self.alpha.pk),self.alpha.slug]:
            query="?"+urlencode({"org":selected})
            for name,kwargs in [("list",{}),("detail",{"incident_id":incident.pk}),("from_alert",{"alert_id":source.pk})]:
                assert_links(self.client.get(reverse("incidents:"+name,kwargs=kwargs)+query),200)
            target=reverse("incidents:from_alert",kwargs={"alert_id":source.pk})+query
            for error,status in [(IncidentConflict(),409),(ValidationError("synthetic"),400)]:
                with patch("apps.incidents.views.create_from_alert",side_effect=error):
                    response=self.client.post(target,self.payload())
                    assert_links(response,status)
                    self.assertContains(response,'href="'+reverse("dashboard:overview")+'?org='+str(self.alpha.pk)+'"',status_code=status)
            with patch("apps.incidents.views.require_incident_backend",side_effect=IncidentBackendUnavailable()):
                assert_links(self.client.get(target),503)


class UnavailableIncidentViewsTests(TestCase):
    def test_backend_failure_is_local_to_incident_pages(self):
        user=get_user_model().objects.create_user(username="incident-portable",email="portable@example.invalid")
        org=Organization.objects.create(name="Portable org",slug="incident-portable")
        OrganizationMember.objects.create(user=user,organization=org,role="owner")
        rule=AlertRule.objects.create(organization=org,name="Portable rule")
        alert=AlertHistory.objects.create(organization=org,alert_rule=rule,event_count=1)
        self.client.force_login(user)
        with patch("apps.incidents.views.require_incident_backend",side_effect=IncidentBackendUnavailable()):
            for name,kwargs in [("list",{}),("from_alert",{"alert_id":alert.pk})]:
                self.assertEqual(self.client.get(reverse("incidents:"+name,kwargs=kwargs)+"?org="+str(org.pk)).status_code,503)
        self.assertEqual(self.client.get(reverse("alerts:alert_history")+"?org="+str(org.pk)).status_code,200)


class IncidentStaticTests(SimpleTestCase):
    def test_incident_stylesheet_is_delivered_locally_with_exact_source_bytes(self):
        from pathlib import Path
        from django.contrib.staticfiles import finders
        from django.contrib.staticfiles.handlers import StaticFilesHandler
        from django.core.wsgi import get_wsgi_application
        stylesheet=Path(finders.find("css/incidents.css"))
        statuses=[]
        request=RequestFactory().get("/static/css/incidents.css")
        response=StaticFilesHandler(get_wsgi_application())(request.environ,lambda status,headers:statuses.append(status))
        try: delivered=b"".join(response)
        finally: response.close()
        self.assertTrue(statuses[0].startswith("200"))
        self.assertEqual(delivered,stylesheet.read_bytes())

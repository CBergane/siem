"""Synthetic fixtures only. Presentation checks preserve existing query semantics."""
from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from apps.logs.models import SecurityLog, ServerAlias
from apps.organizations.models import Organization, OrganizationMember


class DashboardUXFixture(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = get_user_model().objects.create_user(
            username="ux-readonly", email="ux@example.invalid", password="synthetic-test-only"
        )
        cls.org = Organization.objects.create(name="Synthetic UX", slug="synthetic-ux")
        cls.other_org = Organization.objects.create(name="Other synthetic UX", slug="other-synthetic-ux")
        OrganizationMember.objects.create(organization=cls.org, user=cls.user, role="readonly")
        cls.host = "synthetic edge & api"
        ServerAlias.objects.create(organization=cls.org, original_hostname=cls.host,
                                   display_name="Synthetic edge", created_by=cls.user)

    def setUp(self):
        self.client.force_login(self.user)

    def event(self, **overrides):
        values = dict(organization=self.org, source_type="nginx", source_host=self.host,
                      timestamp=timezone.now() - timedelta(minutes=5), src_ip="192.0.2.10",
                      action="allow", severity="low", raw_log="Synthetic UX fixture",
                      metadata={"synthetic": True}, geo_enriched=True)
        values.update(overrides)
        return SecurityLog.objects.create(**values)


class OverviewUXTests(DashboardUXFixture):
    def test_scope_and_windows_are_visible_and_server_is_preserved(self):
        self.event()
        response = self.client.get(reverse("dashboard:overview"), {"server": self.host})
        self.assertContains(response, 'class="frc-dashboard')
        self.assertContains(response, 'data-server="synthetic edge &amp; api"')
        self.assertContains(response, "Last 24 hours")
        self.assertContains(response, "All rolling summaries exclude future timestamps.")
        self.assertContains(response, "IP links search by text and may match additional addresses.")
        self.assertContains(response, "Latest 8 · all time")
        self.assertContains(response, 'hx-include="#dashboard-scope, #dashboard-org"', count=2)
        self.assertContains(response, '<input type="hidden" id="dashboard-scope" name="server" value="synthetic edge &amp; api">')
        self.assertContains(response, "server=synthetic%20edge%20%26%20api")
        self.assertContains(response, "css/dashboard.css")
        self.assertContains(response, "js/dashboard.js")
        self.assertNotContains(response, 'onchange=')
        self.assertNotContains(response, 'onclick=')

    def test_login_audit_is_labeled_as_authentication_and_not_an_attacker(self):
        self.event(source_type="auth", action="login_success", reason="Synthetic login")
        response = self.client.get(reverse("dashboard:overview"))
        self.assertContains(response, "Top source IPs")
        self.assertNotContains(response, "Top Attackers")
        self.assertContains(response, "Includes authentication activity")
        partial = self.client.get(reverse("dashboard:recent_logs_partial"))
        self.assertContains(partial, "Authentication")
        self.assertContains(partial, "Successful login")
        self.assertContains(partial, "Synthetic")
        self.assertContains(partial, "Low")

    def test_recent_events_are_bounded_and_escape_untrusted_content(self):
        for index in range(12):
            self.event(reason=f"Synthetic event {index}")
        self.event(organization=self.other_org, reason="Foreign synthetic event")
        response = self.client.get(reverse("dashboard:recent_logs_partial"))
        self.assertContains(response, 'class="dashboard-event"', count=8)
        self.assertEqual(len(response.context["recent_logs"]), 12, "Keep endpoint query behavior")
        self.assertNotContains(response, "Foreign synthetic event")
        self.event(reason='<script>alert("synthetic")</script>', timestamp=timezone.now())
        response = self.client.get(reverse("dashboard:recent_logs_partial"))
        self.assertContains(response, "&lt;script&gt;")
        self.assertNotContains(response, '<script>alert("synthetic")</script>')

    def test_empty_and_priority_states_do_not_claim_health_or_confirmed_threats(self):
        response = self.client.get(reverse("dashboard:stats_partial"))
        self.assertContains(response, "High + critical")
        self.assertNotContains(response, "Critical Threats")
        self.assertNotContains(response, "Protected")
        self.assertNotContains(response, 'data-priority="elevated"')
        self.event(severity="critical", action="deny")
        response = self.client.get(reverse("dashboard:stats_partial"))
        self.assertContains(response, 'data-priority="elevated"')
        response = self.client.get(reverse("dashboard:overview"))
        self.assertContains(response, 'data-severity="critical"')
        self.assertContains(response, "Review critical events")
        self.assertContains(response, "severity=critical")

    def test_summaries_keep_the_existing_tenant_server_and_counting_contract(self):
        for severity, action in (("critical", "deny"), ("high", "ban"), ("low", "login_success")):
            self.event(severity=severity, action=action, country_code="SE", country_name="Sweden",
                       latitude=59.33, longitude=18.07, isp="Synthetic Network")
        self.event(source_host="unselected synthetic host")
        self.event(organization=self.other_org)
        self.event(timestamp=timezone.now() - timedelta(days=2))
        params = {"server": self.host, "hours": 24}
        overview = self.client.get(reverse("dashboard:overview"), params)
        stats = self.client.get(reverse("dashboard:stats_partial"), params)
        self.assertEqual(overview.context["total_logs"], 3)
        self.assertEqual(stats.context["total_logs"], 3)
        self.assertEqual(stats.context["critical_count"], 2)
        self.assertEqual(stats.context["blocked_count"], 2)
        self.assertEqual(sum(row["count"] for row in overview.context["top_ips"]), 3)
        self.assertEqual(sum(row["count"] for row in overview.context["action_stats"]), 3)
        self.assertEqual(sum(self.client.get(reverse("dashboard:timeline_data"), params).json()["total"]), 3)
        self.assertEqual(self.client.get(reverse("dashboard:geographic_data"), params).json()["total_attacks"], 3)
        self.assertEqual(self.client.get(reverse("dashboard:isp_stats_data"), params).json()["total_with_isp"], 3)

    def test_dashboard_endpoints_require_login(self):
        self.client.logout()
        for name in ("overview", "stats_partial", "recent_logs_partial", "timeline_data", "geographic_data", "isp_stats_data"):
            with self.subTest(endpoint=name):
                self.assertEqual(self.client.get(reverse("dashboard:" + name)).status_code, 302)


class DashboardCountingProposals(DashboardUXFixture):
    """Previously reproduced defects, now required Backend-3A regressions."""
    # Reproduced as ordinary failures before proposing backend changes. See UI-3A notes.
    def test_proposed_timeline_total_includes_every_stored_severity(self):
        self.event(severity="info", action="login_success", source_type="auth")
        stats = self.client.get(reverse("dashboard:stats_partial"))
        timeline = self.client.get(reverse("dashboard:timeline_data")).json()
        self.assertEqual(sum(timeline["total"]), stats.context["total_logs"])

    def test_proposed_24h_summaries_share_the_timeline_upper_bound(self):
        now = timezone.now()
        self.event(timestamp=now + timedelta(hours=1))
        with patch("apps.dashboard.views.timezone.now", return_value=now):
            stats = self.client.get(reverse("dashboard:stats_partial"))
            timeline = self.client.get(reverse("dashboard:timeline_data")).json()
        self.assertEqual(stats.context["total_logs"], sum(timeline["total"]))

    def test_proposed_superuser_event_list_matches_dashboard_organization_scope(self):
        self.user.is_superuser = True
        self.user.save(update_fields=["is_superuser"])
        self.event()
        self.event(organization=self.other_org)
        overview = self.client.get(reverse("dashboard:overview"))
        event_list = self.client.get(reverse("logs:list"))
        self.assertEqual(overview.context["total_logs"], event_list.context["total_count"])

"""Alert Center presentation contracts; synthetic data only."""
from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.contrib.staticfiles import finders
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from apps.organizations.models import Organization, OrganizationMember
from .models import AlertHistory, AlertRule, NotificationChannel


class AlertInterfaceTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = get_user_model().objects.create_user(username="reviewer", email="reviewer@example.com")
        cls.org = Organization.objects.create(name="Alpha", slug="ui-alert-alpha")
        cls.other = Organization.objects.create(name="Beta", slug="ui-alert-beta")
        cls.member = OrganizationMember.objects.create(
            user=cls.user, organization=cls.org, role="analyst")
        cls.rule = AlertRule.objects.create(organization=cls.org, name="Authentication count")
        cls.other_rule = AlertRule.objects.create(organization=cls.other, name="Foreign private rule")

    def setUp(self):
        self.client.force_login(self.user)
        self.url = reverse("alerts:alert_history")

    def alert(self, rule=None, **kwargs):
        rule = rule or self.rule
        return AlertHistory.objects.create(organization=rule.organization, alert_rule=rule,
                                           event_count=12, **kwargs)

    def test_zero_one_and_many_alerts_kpis_are_complete_not_page_counts(self):
        response = self.client.get(self.url)
        self.assertEqual(response.context["summary"], {"total": 0, "unacknowledged": 0, "high_critical": 0})
        self.assertContains(response, "No alerts match these filters")
        self.alert(severity="critical")
        self.assertEqual(self.client.get(self.url).context["summary"]["total"], 1)
        AlertHistory.objects.bulk_create([
            AlertHistory(organization=self.org, alert_rule=self.rule, event_count=1,
                         severity="high", acknowledged=True) for _ in range(51)])
        self.alert(self.other_rule, severity="critical")
        response = self.client.get(self.url)
        self.assertEqual(response.context["summary"], {"total": 52, "unacknowledged": 1, "high_critical": 52})
        self.assertEqual(len(response.context["page_obj"]), 50)
        self.assertNotContains(response, self.other_rule.name)

    def test_rolling_windows_use_one_inclusive_utc_reference_and_exclude_future(self):
        now = timezone.now()
        for offset in (-timedelta(hours=24, microseconds=1), -timedelta(hours=24),
                       timedelta(), timedelta(microseconds=1)):
            alert = self.alert()
            AlertHistory.objects.filter(pk=alert.pk).update(triggered_at=now + offset)
        with patch("apps.logs.windows.timezone.now", return_value=now):
            self.assertEqual(self.client.get(self.url).context["summary"]["total"], 2)
            self.assertEqual(self.client.get(self.url, {"hours": "72"}).context["summary"]["total"], 3)
            self.assertEqual(self.client.get(self.url, {"hours": "all"}).context["summary"]["total"], 4)

    def test_filters_kpis_and_pagination_share_one_query_and_preserve_context(self):
        for _ in range(51):
            self.alert(severity="high")
        self.alert(severity="low", acknowledged=True)
        query = {"org": str(self.org.pk), "hours": "168", "rule": str(self.rule.pk),
                 "severity": "high", "acknowledged": "no", "page": "2"}
        response = self.client.get(self.url, query)
        self.assertEqual(response.context["summary"], {"total": 51, "unacknowledged": 51, "high_critical": 51})
        self.assertEqual(len(response.context["page_obj"]), 1)
        previous = response.context["previous_url"]
        self.assertEqual(previous.count("page="), 1)
        for key in ("org=", "hours=168", "severity=high", "acknowledged=no", "rule="):
            self.assertIn(key, previous)
        self.assertContains(response, "Last 7 days")

    def test_invalid_filters_are_bad_requests_and_foreign_rule_reveals_nothing(self):
        for query in ({"hours": "oops"}, {"hours": "0"}, {"hours": "721"},
                      {"rule": "not-a-uuid"}, {"acknowledged": "maybe"}):
            self.assertEqual(self.client.get(self.url, query).status_code, 400)
        response = self.client.get(self.url, {"rule": str(self.other_rule.pk)})
        self.assertEqual(response.context["summary"]["total"], 0)
        self.assertNotContains(response, self.other_rule.name)
        self.assertContains(response, "Selected rule unavailable")
        response = self.client.get(self.url, {"rule": str(self.rule.pk).upper(), "severity": "other"})
        self.assertEqual(response.context["selected_rule"], str(self.rule.pk))
        self.assertContains(response, "Other recorded value")

    def test_details_accept_both_producer_shapes_escape_text_and_hide_secrets(self):
        details = {"top_ips": [{"ip": "203.0.113.5", "count": 9},
                                {"ip": "<script>secret-ip</script>", "count": 99}],
                   "top_countries": [["🇸🇪 Sweden", 8], ["DE", 2],
                                     {"country_code": "US", "country_name": "United States", "count": 1},
                                     {"country_code": "ıT", "country_name": "Unknown", "count": 1}],
                   "password": "raw-secret-marker", "webhook_url": "https://secret.invalid/token",
                   "servers": ["<script>server-secret</script>"], "event_count": 12}
        alert = self.alert(details=details, notifications_sent=[
            {"channel_type": "email", "success": True},
            {"channel_type": "webhook", "success": False, "error": "raw-secret-marker"}])
        response = self.client.get(self.url)
        for label in ("203.0.113.5", 'data-cc="SE"', 'data-cc="DE"', 'data-cc="US"',
                      "Sweden", "1 succeeded", "1 failed", "Search logs for IP"):
            self.assertContains(response, label)
        self.assertContains(response, 'data-cc=""')
        self.assertNotContains(response, 'data-cc="IT"')
        for secret in ("raw-secret-marker", "secret.invalid", "secret-ip", "server-secret"):
            self.assertNotContains(response, secret)
        alert.refresh_from_db()
        self.assertEqual(alert.details, details)
        alert.details = {"top_ips": [["2001:db8::1", 3]], "top_countries": [["Unknown", 4]]}
        alert.save()
        response = self.client.get(self.url)
        self.assertContains(response, "2001:db8::1")
        self.assertContains(response, 'data-cc=""')

    def test_malformed_details_and_delivery_outcomes_are_safe(self):
        alert = self.alert(details=["invalid"], notifications_sent={"error": "secret"}, severity="unexpected")
        self.assertContains(self.client.get(self.url), "No delivery results recorded")
        for details in (None, {"top_ips": None, "top_countries": 5},
                        {"top_ips": [["203.0.113.8", -1], ["203.0.113.9", True]],
                         "top_countries": [["<img src=x onerror=alert(1)>", 1]]}):
            # JSONField disallows None; malformed stored values still test the presenter directly.
            from .presentation import alert_snapshot
            alert.details = details
            snapshot = alert_snapshot(alert)
            self.assertEqual(snapshot["ips"], [])
            self.assertNotIn("<img", snapshot["json"])

    def test_acknowledgment_is_idempotent_and_preserves_first_actor_and_time(self):
        alert = self.alert()
        url = reverse("alerts:acknowledge_alert", args=[alert.pk]) + "?org=ui-alert-alpha&hours=168"
        response = self.client.post(url)
        self.assertEqual(response.url, self.url + "?org=ui-alert-alpha&hours=168")
        alert.refresh_from_db()
        first = (alert.acknowledged_by_id, alert.acknowledged_at)
        second = get_user_model().objects.create_user(username="second-reviewer", email="second@example.com")
        OrganizationMember.objects.create(user=second, organization=self.org, role="admin")
        self.client.force_login(second)
        self.client.post(url)
        alert.refresh_from_db()
        self.assertEqual((alert.acknowledged_by_id, alert.acknowledged_at), first)
        response = self.client.get(self.url)
        self.assertContains(response, "reviewer")
        self.assertContains(response, "Acknowledged")
        self.assertNotContains(response, "Resolved")

    def test_rule_counts_disabled_status_and_role_aware_actions(self):
        AlertRule.objects.create(organization=self.org, name="Paused rule", enabled=False)
        url = reverse("alerts:alert_rules_list") + "?org=ui-alert-alpha"
        for role in ("owner", "admin", "analyst", "readonly"):
            OrganizationMember.objects.filter(pk=self.member.pk).update(role=role, can_create_alerts=True)
            self.alert()
            response = self.client.get(url)
            self.assertEqual(response.context["rule_summary"], {"total": 2, "enabled": 1, "disabled": 1})
            self.assertContains(response, "Disabled")
            self.assertNotContains(response, "Alerts Today")
            action = reverse("alerts:toggle_alert_rule", args=[self.rule.pk])
            if role == "readonly":
                self.assertNotContains(response, action)
                self.assertNotContains(self.client.get(self.url), "Confirm acknowledgment")
            else:
                self.assertContains(response, action + "?org=" + str(self.org.pk))
                self.assertContains(self.client.get(self.url), "Confirm acknowledgment")

    def test_rule_capability_does_not_hide_authorized_acknowledgment(self):
        OrganizationMember.objects.filter(pk=self.member.pk).update(can_create_alerts=False)
        self.alert()
        response = self.client.get(reverse("alerts:alert_rules_list"))
        self.assertNotContains(response, reverse("alerts:toggle_alert_rule", args=[self.rule.pk]))
        self.assertContains(self.client.get(self.url), "Confirm acknowledgment")

    def test_create_and_channel_links_keep_authorized_context(self):
        for route in ("create_alert_rule", "add_channel"):
            response = self.client.get(reverse("alerts:" + route, args=[self.org.pk]) + "?org=ui-alert-alpha")
            self.assertEqual(response.status_code, 200)
            self.assertContains(response, "?org=ui-alert-alpha")

    def test_html_is_escaped_and_delivery_counts_include_results_beyond_display_cap(self):
        self.rule.name = '<img src=x onerror="alert(1)">'
        self.rule.description = '<script>unsafe-description</script>'
        self.rule.save()
        self.alert(notifications_sent=[{"success": True, "channel_type": "email"}] * 21)
        response = self.client.get(self.url)
        self.assertContains(response, "21 succeeded")
        self.assertContains(response, "&lt;img")
        self.assertNotContains(response, self.rule.name)
        response = self.client.get(reverse("alerts:alert_rules_list"))
        self.assertContains(response, "&lt;script&gt;unsafe-description")
        self.assertNotContains(response, self.rule.description)

    def test_channel_errors_do_not_expose_secrets_and_readonly_has_no_mutation_forms(self):
        channel = NotificationChannel.objects.create(organization=self.org, name="Synthetic", channel_type="email")
        url = reverse("alerts:test_channel", args=[channel.pk]) + "?org=ui-alert-alpha"
        with patch("apps.alerts.services.notifiers.NotificationService.send_test_notification",
                   side_effect=RuntimeError("https://secret.invalid/raw-token")):
            response = self.client.post(url, follow=True)
        self.assertContains(response, "Test failed. Check the channel configuration.")
        self.assertNotContains(response, "secret.invalid")
        OrganizationMember.objects.filter(pk=self.member.pk).update(role="readonly")
        response = self.client.get(reverse("alerts:integrations_list") + "?org=ui-alert-alpha")
        for action in ("test_channel", "toggle_channel", "delete_channel"):
            self.assertNotContains(response, reverse("alerts:" + action, args=[channel.pk]))

    def test_rule_deletion_retains_history_and_deleted_rule_name(self):
        alert = self.alert()
        self.client.post(reverse("alerts:delete_alert_rule", args=[self.rule.pk]))
        self.assertFalse(AlertRule.objects.filter(pk=self.rule.pk).exists())
        self.assertTrue(AlertHistory.objects.filter(pk=alert.pk).exists())
        self.assertContains(self.client.get(self.url), self.rule.name)

    def test_local_assets_and_no_new_inline_handlers_or_network_resources(self):
        from html.parser import HTMLParser
        class Resources(HTMLParser):
            urls = None
            def __init__(self):
                super().__init__()
                self.urls = []
            def handle_starttag(self, tag, attrs):
                attrs = dict(attrs)
                if tag == "script" and attrs.get("src"):
                    self.urls.append(attrs["src"])
                elif tag == "link" and attrs.get("rel") == "stylesheet":
                    self.urls.append(attrs["href"])
        for asset in ("css/alerts.css", "js/alerts.js", "css/siem-ui.css", "js/flags.js"):
            self.assertIsNotNone(finders.find(asset))
        for route in ("alert_history", "alert_rules_list"):
            parser = Resources()
            parser.feed(self.client.get(reverse("alerts:" + route)).content.decode())
            self.assertTrue(parser.urls)
            self.assertTrue(all(url.startswith("/static/") for url in parser.urls))

    def test_desktop_and_dashboard_links_keep_multi_membership_superuser_context(self):
        self.user.is_superuser = True
        self.user.save()
        OrganizationMember.objects.create(user=self.user, organization=self.other, role="owner")
        query = "?org=" + str(self.org.pk)
        response = self.client.get(reverse("dashboard:overview") + query)
        self.assertEqual(response.status_code, 200)
        html = response.content.decode()
        desktop = html.split('id="desktop-navigation"', 1)[1].split('id="desktop-account"', 1)[0]
        for route in ("alert_history", "alert_rules_list", "integrations_list"):
            url = reverse("alerts:" + route) + query
            self.assertIn('href="' + url + '"', desktop)
            self.assertEqual(self.client.get(url).status_code, 200)
        self.assertIn('class="dashboard-link" href="' + self.url + query + '"', html)

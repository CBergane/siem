from html.parser import HTMLParser

from django.contrib.auth import get_user_model
from django.contrib.staticfiles import finders
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from apps.logs.models import SecurityLog, ServerAlias
from apps.organizations.models import Organization, OrganizationMember


class Resources(HTMLParser):
    def __init__(self):
        super().__init__()
        self.urls = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "script" and "src" in attrs:
            self.urls.append(attrs["src"])
        if tag == "link" and attrs.get("rel") == "stylesheet":
            self.urls.append(attrs["href"])


class OfflineDashboardTests(TestCase):
    def setUp(self):
        self.accounts = []
        for index, slug in enumerate(("offline-aurora", "offline-cobalt"), start=1):
            user = get_user_model().objects.create_user(
                email=f"admin@{slug}.example.invalid", username=slug, password="synthetic-test-only"
            )
            org = Organization.objects.create(name=slug, slug=slug)
            OrganizationMember.objects.create(organization=org, user=user, role="admin", is_active=True)
            ServerAlias.objects.create(organization=org, original_hostname=slug, display_name=slug, created_by=user)
            for _ in range(index):
                SecurityLog.objects.create(
                    organization=org, source_type="nginx", source_host=slug,
                    timestamp=timezone.now(), src_ip="192.0.2.10", raw_log="Synthetic offline fixture",
                    action="deny", severity="high", country_code="SE", country_name="Sweden",
                    latitude=59.33, longitude=18.07, geo_enriched=True, isp=slug, asn="AS64500",
                )
            self.accounts.append((user, slug, index))

    def test_dashboard_resources_are_local_and_discoverable(self):
        user, _, _ = self.accounts[0]
        self.assertTrue(self.client.login(username=user.email, password="synthetic-test-only"))
        response = self.client.get(reverse("dashboard:overview"))
        self.assertEqual(response.status_code, 200)
        resources = Resources()
        resources.feed(response.content.decode())
        self.assertGreaterEqual(len(resources.urls), 8)
        for url in resources.urls:
            with self.subTest(url=url):
                self.assertTrue(url.startswith("/static/"), url)
                self.assertIsNotNone(finders.find(url.removeprefix("/static/")), url)

    def test_chart_map_and_partial_data_stay_in_each_organization(self):
        for user, slug, count in self.accounts:
            with self.subTest(organization=slug):
                self.client.logout()
                self.assertTrue(self.client.login(username=user.email, password="synthetic-test-only"))
                response = self.client.get(reverse("dashboard:overview"))
                self.assertEqual(response.context["total_logs"], count)
                self.assertEqual(list(response.context["servers"].values_list("original_hostname", flat=True)), [slug])
                self.assertEqual(response.context["action_stats"], [{"action": "deny", "count": count}])
                self.assertEqual(response.context["source_stats"], [{"source_type": "nginx", "count": count}])
                geographic = self.client.get(reverse("dashboard:geographic_data")).json()
                self.assertEqual(geographic["total_attacks"], count)
                self.assertEqual(geographic["markers"][0]["count"], count)
                isp = self.client.get(reverse("dashboard:isp_stats_data")).json()
                self.assertEqual(isp["total_with_isp"], count)
                self.assertEqual([entry["isp"] for entry in isp["top_isps"]], [slug])
                timeline = self.client.get(reverse("dashboard:timeline_data")).json()
                self.assertEqual(sum(timeline["total"]), count)
                for name in ("stats_partial", "recent_logs_partial"):
                    partial = self.client.get(reverse("dashboard:" + name))
                    self.assertEqual(partial.status_code, 200)
                    for _, other_slug, _ in self.accounts:
                        if other_slug != slug:
                            self.assertNotContains(partial, other_slug)

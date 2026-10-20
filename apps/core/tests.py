import os
import re
from unittest import mock

from django.contrib.auth import get_user_model
from django.contrib.auth.models import AnonymousUser
from django.template.loader import render_to_string
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from apps.logs.models import SecurityLog, ServerAlias
from apps.organizations.models import Organization, OrganizationMember


class HealthCheckTests(TestCase):
    def test_health_check_ok(self):
        response = self.client.get("/health/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "ok"})


class RootRedirectTests(TestCase):
    def test_root_redirects_to_landing(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response["Location"], "/landing/")


@override_settings(ENABLE_GEO_LOOKUP=False)
class PublicLandingPageTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.create(name="Private tenant fixture", slug="private-fixture")
        ServerAlias.objects.create(
            organization=cls.org,
            original_hostname="private-host.example",
            display_name="Private server fixture",
        )
        SecurityLog.objects.create(
            organization=cls.org,
            source_type="nginx",
            source_host="private-host.example",
            timestamp=timezone.now(),
            src_ip="192.0.2.99",
            action="deny",
            severity="high",
            raw_log="Private customer event fixture",
        )

    def test_anonymous_landing_has_existing_access_destinations(self):
        response = self.client.get(reverse("landing"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Bring your security logs into one place.")
        for name, path in (("login", "/login/"), ("request_join", "/request-join/")):
            with self.subTest(name=name):
                self.assertEqual(reverse(name), path)
                self.assertContains(response, f'href="{path}"')
        self.assertContains(response, "Access requests are reviewed")
        self.assertContains(response, "does not create an account")
        self.assertNotContains(response, 'href="/dashboard/"')

    def test_sections_have_a_single_heading_and_real_anchor_destinations(self):
        response = self.client.get(reverse("landing"))
        self.assertContains(response, "<h1", count=1)
        for section in ("platform", "features", "preview", "how", "architecture", "access"):
            with self.subTest(section=section):
                self.assertContains(response, f'id="{section}"')
        for section in ("platform", "features", "how"):
            self.assertContains(response, f'href="#{section}"')
        self.assertContains(response, "Skip to content")
        self.assertContains(response, "<summary")
        self.assertContains(response, 'aria-label="Public mobile navigation"')

    def test_live_platform_statistics_are_not_presented(self):
        content = render_to_string("core/landing.html", {
            "user": AnonymousUser(),
            "stats": {"organizations": 938421, "servers": 827319, "threats_blocked": 716287,
                      "uptime": 99.9, "response_time": 50},
        })
        for unsupported in ("938421", "827319", "716287", "99.9", "50ms", "Uptime / RT",
                            "Enterprise-grade", "Guaranteed uptime"):
            with self.subTest(unsupported=unsupported):
                self.assertNotIn(unsupported, content)
        response = self.client.get(reverse("landing"))
        self.assertEqual(response.context["stats"]["organizations"], 1)
        self.assertEqual(response.context["stats"]["servers"], 1)

    def test_preview_is_static_and_never_renders_customer_records(self):
        response = self.client.get(reverse("landing"))
        self.assertContains(response, "Illustrative preview — synthetic data")
        self.assertContains(response, "Event timeline")
        self.assertContains(response, "Recent log activity")
        for private_value in (self.org.name, "Private server fixture", "private-host.example",
                              "192.0.2.99", "Private customer event fixture"):
            self.assertNotContains(response, private_value)
        for live_request in ("/dashboard/api/", "/dashboard/partials/", "hx-get=", "fetch(", "setInterval("):
            self.assertNotContains(response, live_request)

    def test_authenticated_landing_keeps_application_navigation(self):
        for is_superuser in (False, True):
            with self.subTest(is_superuser=is_superuser):
                user = get_user_model().objects.create_user(
                    email=f"nav-{is_superuser}@example.com", username=f"nav-{is_superuser}",
                    password="test-password-123", is_superuser=is_superuser,
                )
                OrganizationMember.objects.create(user=user, organization=self.org, role="readonly")
                self.client.force_login(user)
                landing = self.client.get(reverse("landing"))
                dashboard = self.client.get(reverse("dashboard:overview"))
                landing_nav = re.search(r"<nav\b.*?</nav>", landing.content.decode(), re.S).group()
                dashboard_nav = re.search(r"<nav\b.*?</nav>", dashboard.content.decode(), re.S).group()
                self.assertEqual(re.findall(r'href="([^"]+)"', landing_nav),
                                 re.findall(r'href="([^"]+)"', dashboard_nav))
                self.assertIn(f'action="{reverse("account_logout")}"', landing_nav)
                self.assertIn('method="post"', landing_nav)
                self.assertIn('name="csrfmiddlewaretoken"', landing_nav)
                self.assertEqual("/super/join-requests/" in landing_nav, is_superuser)
                self.assertNotIn("Public mobile navigation", landing_nav)

    def test_public_redesign_does_not_grant_application_access(self):
        for name in ("dashboard:overview", "logs:list", "alerts:alert_history"):
            with self.subTest(name=name):
                response = self.client.get(reverse(name))
                self.assertEqual(response.status_code, 302)
                self.assertTrue(response.url.startswith(reverse("login") + "?next="))

    def test_landing_stylesheet_is_not_loaded_by_other_pages(self):
        stylesheet = 'href="/static/css/public-landing.css"'
        self.assertContains(self.client.get(reverse("landing")), stylesheet)
        for name in ("login", "request_join"):
            with self.subTest(name=name):
                self.assertNotContains(self.client.get(reverse(name)), stylesheet)
        user = get_user_model().objects.create_user(
            email="styles@example.com", username="styles", password="test-password-123",
        )
        self.client.force_login(user)
        self.assertNotContains(self.client.get(reverse("dashboard:overview")), stylesheet)

    def test_access_forms_keep_existing_templates_and_csrf(self):
        client = Client(enforce_csrf_checks=True)
        for name, template in (("login", "registration/login.html"),
                               ("request_join", "core/request_join.html")):
            with self.subTest(name=name):
                response = client.get(reverse(name))
                self.assertEqual(response.status_code, 200)
                self.assertTemplateUsed(response, template)
                self.assertContains(response, 'name="csrfmiddlewaretoken"')
                self.assertEqual(client.post(reverse(name), {}).status_code, 403)


class SuperJoinRequestsTests(TestCase):
    def test_super_join_requests_forbidden_for_non_superuser(self):
        user = get_user_model().objects.create_user(
            email="user@example.com",
            username="user",
            password="password123",
        )
        self.client.force_login(user)
        response = self.client.get("/super/join-requests/")
        self.assertEqual(response.status_code, 403)

    def test_super_join_requests_ok_for_superuser(self):
        admin = get_user_model().objects.create_superuser(
            email="admin@example.com",
            username="admin",
            password="password123",
        )
        self.client.force_login(admin)
        response = self.client.get("/super/join-requests/")
        self.assertEqual(response.status_code, 200)


class SuperuserNavLinkTests(TestCase):
    def test_super_link_visible_for_superuser_only(self):
        admin = get_user_model().objects.create_superuser(
            email="admin@example.com",
            username="admin",
            password="password123",
        )
        self.client.force_login(admin)
        response = self.client.get("/dashboard/")
        self.assertContains(response, "/super/join-requests/")

        user = get_user_model().objects.create_user(
            email="user@example.com",
            username="user",
            password="password123",
        )
        self.client.force_login(user)
        response = self.client.get("/dashboard/")
        self.assertNotContains(response, "/super/join-requests/")


class JoinRequestNotificationTests(TestCase):
    @override_settings(CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}})
    @mock.patch("apps.core.views.requests.post")
    def test_notify_discord_called_when_enabled(self, mock_post):
        mock_post.return_value.status_code = 204
        with mock.patch.dict(
            os.environ,
            {"ENABLE_DISCORD_NOTIFICATIONS": "true", "DISCORD_WEBHOOK_URL": "https://discord.com/api/webhooks/1443243068559200337/9jl8IctoAgIEBKYpFwlOynaXaYWL2ESZVV3B4GuZN64YVx1jBty0h3vBDJmAM4U3VBUO"},
            clear=False,
        ):
            response = self.client.post(
                "/request-join/",
                {
                    "email": "new@example.com",
                    "full_name": "New User",
                    "company": "Acme",
                    "message": "Please add me",
                },
            )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(mock_post.called)


class SuperTenantsTests(TestCase):
    def test_super_tenants_access_and_rows(self):
        admin = get_user_model().objects.create_superuser(
            email="admin@example.com",
            username="admin",
            password="password123",
        )
        self.client.force_login(admin)
        org = Organization.objects.create(name="Alpha Org", slug="alpha-org")
        response = self.client.get("/super/tenants/")
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, org.name)
        self.assertContains(response, "Allowed servers: 2")

    def test_super_tenants_forbidden_for_non_superuser(self):
        user = get_user_model().objects.create_user(
            email="user@example.com",
            username="user",
            password="password123",
        )
        self.client.force_login(user)
        response = self.client.get("/super/tenants/")
        self.assertEqual(response.status_code, 403)

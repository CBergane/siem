import os
import re
from unittest import mock

from django.contrib.auth import get_user_model
from django.contrib.auth.models import AnonymousUser
from django.contrib.messages import constants as message_levels
from django.contrib.messages.storage.base import Message
from django.core.cache import cache
from django.template.loader import render_to_string
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from apps.logs.models import SecurityLog, ServerAlias
from apps.organizations.models import Organization, OrganizationMember
from apps.core.models import JoinRequest
from apps.core.forms import JoinRequestForm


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


@override_settings(CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache",
                                      "LOCATION": "ui1b-public-presentation"}})
class PublicAccessPresentationTests(TestCase):
    def test_anonymous_forms_have_public_identity_landmarks_and_destinations(self):
        for name, heading in (("login", "Sign in"), ("request_join", "Request access")):
            with self.subTest(name=name):
                response = self.client.get(reverse(name))
                self.assertEqual(response.status_code, 200)
                self.assertContains(response, "Firewall Report Center")
                self.assertContains(response, f"<h1>{heading}</h1>", html=True)
                self.assertContains(response, "<h1", count=1)
                self.assertContains(response, '<main id="access-content" tabindex="-1"')
                self.assertContains(response, 'href="#access-content"')
                self.assertContains(response, '<nav aria-label="Public navigation"')
                self.assertContains(response, f'href="{reverse("landing")}"')
                other = "request_join" if name == "login" else "login"
                self.assertContains(response, f'href="{reverse(other)}"')
                self.assertContains(response, 'name="csrfmiddlewaretoken"')
                self.assertContains(response, 'href="/static/css/output.css"', count=1)
                self.assertContains(response, 'href="/static/css/public-auth.css"', count=1)
                self.assertNotContains(response, 'href="/static/css/public-landing.css"')

    def test_forms_have_no_decorative_lookup_or_unsupported_claims(self):
        for name in ("login", "request_join"):
            response = self.client.get(reverse(name))
            for removed in ("ipify", "fetch(", "setInterval(", "Connection established",
                            "Enterprise-grade", "99.9", "50ms", "SecLog", "cyber-grid",
                            "matrix-bg", "particle", "terminal-cursor", "login-body"):
                with self.subTest(name=name, removed=removed):
                    self.assertNotContains(response, removed)

    def test_login_keeps_fields_autocomplete_and_reset_destination(self):
        response = self.client.get(reverse("login") + "?next=/logs/")
        self.assertContains(response, '<label for="id_username">Email</label>', html=True)
        self.assertContains(response, '<label for="id_password">Password</label>', html=True)
        for name, input_type, autocomplete in (("username", "text", "username"),
                                               ("password", "password", "current-password")):
            tag = re.search(rf'<input\b[^>]*name="{name}"[^>]*>', response.content.decode()).group()
            for attribute in (f'type="{input_type}"', f'autocomplete="{autocomplete}"', "required"):
                self.assertIn(attribute, tag)
        self.assertContains(response, 'name="remember_me"')
        self.assertContains(response, '<label for="remember-me">Remember me</label>', html=True)
        self.assertEqual(reverse("account_reset_password"), "/accounts/password/reset/")
        self.assertContains(response, f'href="{reverse("account_reset_password")}"')
        # A relative POST preserves the view's query-string next contract.
        self.assertContains(response, '<form method="post" class="auth-form">')

    def test_login_field_errors_are_associated_and_password_is_not_echoed(self):
        response = self.client.post(reverse("login"), {})
        for name in ("username", "password"):
            tag = re.search(rf'<input\b[^>]*name="{name}"[^>]*>', response.content.decode()).group()
            self.assertIn('aria-invalid="true"', tag)
            self.assertIn(f'aria-describedby="id_{name}_errors"', tag)
            self.assertContains(response, f'id="id_{name}_errors"')
        response = self.client.post(reverse("login"), {
            "username": 'unknown<user>@example.com', "password": "synthetic-secret-never-echo",
        })
        self.assertContains(response, 'role="alert"')
        self.assertContains(response, "Invalid username or password.")
        self.assertContains(response, "unknown&lt;user&gt;@example.com")
        self.assertNotContains(response, "synthetic-secret-never-echo")

    def test_request_fields_keep_validation_autocomplete_and_help(self):
        response = self.client.get(reverse("request_join"))
        self.assertContains(response, "Submitting a request does not automatically create an account or grant organization membership.")
        form = response.context["form"]
        for name, autocomplete in (("email", "email"), ("full_name", "name"),
                                   ("company", "organization"), ("message", None)):
            with self.subTest(name=name):
                tag = re.search(rf'<(?:input|textarea)\b[^>]*name="{name}"[^>]*>', response.content.decode()).group()
                self.assertContains(response, f'<label for="id_{name}">')
                self.assertIn(f'aria-describedby="id_{name}_help"', tag)
                self.assertContains(response, f'id="id_{name}_help"')
                self.assertEqual(" required" in tag, name == "email")
                self.assertEqual(form.fields[name].required, name == "email")
                if autocomplete:
                    self.assertIn(f'autocomplete="{autocomplete}"', tag)
                if name in ("full_name", "company"):
                    self.assertIn('maxlength="120"', tag)

    def test_request_invalid_values_are_escaped_retained_and_linked_to_errors(self):
        response = self.client.post(reverse("request_join"), {
            "email": "invalid", "full_name": "N" * 121, "company": '<script>alert("synthetic")</script>',
            "message": "</textarea><script>synthetic</script>",
        })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(set(response.context["form"].errors), {"email", "full_name"})
        self.assertEqual(JoinRequest.objects.count(), 0)
        for name in ("email", "full_name"):
            tag = re.search(rf'<input\b[^>]*name="{name}"[^>]*>', response.content.decode()).group()
            self.assertIn('aria-invalid="true"', tag)
            self.assertIn(f'id_{name}_errors', tag)
            self.assertContains(response, f'id="id_{name}_errors"')
        self.assertContains(response, "&lt;script&gt;")
        self.assertContains(response, "&lt;/textarea&gt;")
        self.assertNotContains(response, '<script>alert("synthetic")</script>')

    def test_auth_styles_do_not_load_on_landing_or_application_pages(self):
        self.assertNotContains(self.client.get(reverse("landing")), "css/public-auth.css")
        user = get_user_model().objects.create_user(email="style@example.com", username="style", password="test-password-123")
        self.client.force_login(user)
        dashboard = self.client.get(reverse("dashboard:overview"))
        self.assertNotContains(dashboard, "css/public-auth.css")
        request_page = self.client.get(reverse("request_join"))
        for response in (dashboard, request_page):
            self.assertContains(response, f'action="{reverse("account_logout")}"')
            self.assertContains(response, 'method="post"')
            self.assertContains(response, 'name="csrfmiddlewaretoken"')
        dashboard_nav = re.search(r"<nav\b.*?</nav>", dashboard.content.decode(), re.S).group()
        request_nav = re.search(r"<nav\b.*?</nav>", request_page.content.decode(), re.S).group()
        self.assertEqual(re.findall(r'href="([^"]+)"', dashboard_nav),
                         re.findall(r'href="([^"]+)"', request_nav))

    def test_request_information_and_error_messages_are_accessible_and_escaped(self):
        content = render_to_string("core/request_join.html", {
            "user": AnonymousUser(), "form": JoinRequestForm(), "csrf_token": "synthetic",
            "messages": [Message(message_levels.INFO, "Synthetic request information"),
                         Message(message_levels.ERROR, "<synthetic error>")],
            "DEFAULT_MESSAGE_LEVELS": {"ERROR": message_levels.ERROR},
        })
        self.assertIn('role="status">Synthetic request information</p>', content)
        self.assertIn('role="alert">&lt;synthetic error&gt;</p>', content)


@override_settings(ENABLE_GEO_LOOKUP=False)
class PublicLoginBehaviorTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = get_user_model().objects.create_user(
            email="signin@example.com", username="signin", password="test-password-123",
        )
        cls.org = Organization.objects.create(name="Synthetic org", slug="synthetic-login")
        OrganizationMember.objects.create(user=cls.user, organization=cls.org, role="readonly")

    def test_success_keeps_csrf_query_redirect_session_expiry_and_security_log(self):
        for remember in (False, True):
            with self.subTest(remember=remember):
                client = Client(enforce_csrf_checks=True)
                client.get(reverse("login"))
                data = {"username": self.user.email, "password": "test-password-123",
                        "csrfmiddlewaretoken": client.cookies["csrftoken"].value}
                if remember:
                    data["remember_me"] = "on"
                response = client.post(reverse("login") + "?next=/logs/", data,
                                       REMOTE_ADDR="192.0.2.42", HTTP_USER_AGENT="Synthetic browser")
                self.assertRedirects(response, "/logs/", fetch_redirect_response=False)
                self.assertEqual(client.session["_auth_user_id"], str(self.user.pk))
                self.assertEqual(client.session.get_expire_at_browser_close(), not remember)
        self.assertEqual(SecurityLog.objects.filter(organization=self.org, source_type="auth",
                         action="login_success", src_ip="192.0.2.42", user_agent="Synthetic browser").count(), 2)
        self.assertEqual(OrganizationMember.objects.filter(user=self.user).get().role, "readonly")

    def test_default_redirect_ignores_post_next_and_authenticated_login_redirects(self):
        response = self.client.post(reverse("login"), {
            "username": self.user.email, "password": "test-password-123", "next": "/logs/",
        })
        self.assertRedirects(response, "/dashboard/", fetch_redirect_response=False)
        self.assertRedirects(self.client.get(reverse("login") + "?next=/logs/"),
                             "/dashboard/", fetch_redirect_response=False)

    def test_wrong_password_unknown_and_inactive_user_keep_failure_semantics(self):
        for email in (self.user.email, "unknown@example.com"):
            response = self.client.post(reverse("login"), {"username": email, "password": "wrong"})
            self.assertEqual(response.status_code, 200)
            self.assertIn("__all__", response.context["form"].errors)
            self.assertNotIn("_auth_user_id", self.client.session)
            self.assertContains(response, "Invalid username or password.")
        self.user.is_active = False
        self.user.save(update_fields=["is_active"])
        response = self.client.post(reverse("login"), {"username": self.user.email, "password": "test-password-123"})
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertEqual(SecurityLog.objects.count(), 0)


@override_settings(CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}})
class PublicRequestAccessBehaviorTests(TestCase):
    def setUp(self):
        cache.clear()
        self.addCleanup(cache.clear)
        notification = mock.patch("apps.core.views.requests.post")
        self.notification = notification.start()
        self.addCleanup(notification.stop)
        self.notification.return_value.status_code = 204

    def test_success_keeps_notification_review_message_and_does_not_provision_access(self):
        client = Client(enforce_csrf_checks=True)
        client.get(reverse("request_join"))
        with mock.patch.dict(os.environ, {"ENABLE_DISCORD_NOTIFICATIONS": "true",
                                          "DISCORD_WEBHOOK_URL": "https://notifications.invalid/synthetic"}):
            response = client.post(reverse("request_join"), {
                "email": " New@Example.com ", "full_name": " Synthetic User ", "company": " Example ",
                "message": " Synthetic request ",
                "csrfmiddlewaretoken": client.cookies["csrftoken"].value,
            }, REMOTE_ADDR="192.0.2.45", HTTP_USER_AGENT="Synthetic browser", follow=True)
        self.assertEqual(response.redirect_chain, [("/request-join/", 302)])
        jr = JoinRequest.objects.get()
        self.assertEqual((jr.email, jr.full_name, jr.company, jr.message, jr.status, jr.ip_address, jr.user_agent),
                         ("new@example.com", "Synthetic User", "Example", "Synthetic request", "pending", "192.0.2.45", "Synthetic browser"))
        self.assertContains(response, "Request submitted!")
        self.assertContains(response, 'role="status"')
        self.assertTrue(cache.get("joinreq-ip:192.0.2.45"))
        self.notification.assert_called_once()
        self.assertIn("new@example.com", self.notification.call_args.kwargs["json"]["content"])
        self.assertEqual(get_user_model().objects.count(), 0)
        self.assertEqual(Organization.objects.count(), 0)
        self.assertEqual(OrganizationMember.objects.count(), 0)

    def test_email_only_is_valid_and_missing_email_does_not_submit_or_rate_limit(self):
        response = self.client.post(reverse("request_join"), {"company": "Optional"}, REMOTE_ADDR="192.0.2.46")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(set(response.context["form"].errors), {"email"})
        self.assertEqual(JoinRequest.objects.count(), 0)
        self.assertIsNone(cache.get("joinreq-ip:192.0.2.46"))
        self.notification.assert_not_called()
        response = self.client.post(reverse("request_join"), {"email": "minimal@example.com"}, REMOTE_ADDR="192.0.2.46")
        self.assertRedirects(response, "/request-join/", fetch_redirect_response=False)
        jr = JoinRequest.objects.get()
        self.assertEqual((jr.full_name, jr.company, jr.message), ("", "", ""))

    def test_known_backend_defect_duplicate_request_cannot_redirect_to_form(self):
        JoinRequest.objects.create(email="pending@example.com")
        response = self.client.post(reverse("request_join"), {"email": "pending@example.com"}, REMOTE_ADDR="192.0.2.47")
        self.assertRedirects(response, "/request-join/", fetch_redirect_response=False)
        form_response = self.client.get(response.url)
        self.assertContains(form_response, "You already have a pending request. We’ll get back to you.")
        self.assertEqual([message.level for message in form_response.context["messages"]], [message_levels.INFO])
        self.assertEqual(JoinRequest.objects.count(), 1)
        self.assertEqual(get_user_model().objects.count(), 0)
        self.assertEqual(Organization.objects.count(), 0)
        self.assertEqual(OrganizationMember.objects.count(), 0)
        self.assertIsNone(cache.get("joinreq-ip:192.0.2.47"))
        self.notification.assert_not_called()

    def test_known_backend_defect_rate_limited_request_cannot_redirect_to_form(self):
        with mock.patch("time.time", return_value=1000) as clock:
            cache.set("joinreq-ip:192.0.2.48", True, timeout=60)
            clock.return_value = 1020
            response = self.client.post(reverse("request_join"), {"email": "limited@example.com"}, REMOTE_ADDR="192.0.2.48")
            clock.return_value = 1059
            self.assertTrue(cache.get("joinreq-ip:192.0.2.48"))
            clock.return_value = 1060
            self.assertIsNone(cache.get("joinreq-ip:192.0.2.48"))
        self.assertRedirects(response, "/request-join/", fetch_redirect_response=False)
        form_response = self.client.get(response.url)
        self.assertContains(form_response, "Too many requests. Try again in a minute.")
        self.assertEqual([message.level for message in form_response.context["messages"]], [message_levels.ERROR])
        self.assertEqual(JoinRequest.objects.count(), 0)
        self.assertEqual(get_user_model().objects.count(), 0)
        self.assertEqual(Organization.objects.count(), 0)
        self.assertEqual(OrganizationMember.objects.count(), 0)
        self.notification.assert_not_called()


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

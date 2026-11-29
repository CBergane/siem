"""Actual login responses must never redirect outside the approved local origin."""
import secrets
from unittest.mock import patch
from urllib.parse import urlencode

from django.contrib.auth import get_user_model
from django.db import transaction
from django.test import Client, TestCase, override_settings
from django.urls import reverse

from apps.logs.models import SecurityLog
from apps.organizations.models import Organization, OrganizationMember


class PeerlessClient(Client):
    def _base_environ(self, **request):
        environ = super()._base_environ(**request)
        environ.pop("REMOTE_ADDR", None)
        return environ


@override_settings(ALLOWED_HOSTS=["siem.example.test", "other.example.test"], ENABLE_GEO_LOOKUP=False)
class LoginRedirectSecurityTests(TestCase):
    observations = []
    source_observations = []

    @classmethod
    def setUpTestData(cls):
        cls.password = secrets.token_urlsafe(24)
        cls.user = get_user_model().objects.create_user(
            email="redirect-owner@example.test", username="redirect-owner", password=cls.password,
        )
        cls.org = Organization.objects.create(name="Fictional redirect tenant", slug="redirect-tenant")
        OrganizationMember.objects.create(user=cls.user, organization=cls.org, role="owner")
        cls.other_org = Organization.objects.create(name="Other fictional tenant", slug="other-redirect-tenant")

    def post_login(self, destination=None, *, expected="/dashboard/", secure=False,
                   host="siem.example.test", post_next=None, **headers):
        client = Client()
        url = reverse("login")
        if destination is not None:
            url += "?" + urlencode({"next": destination})
        data = {"username": self.user.email, "password": self.password}
        if post_next is not None:
            data["next"] = post_next
        response = client.post(url, data, secure=secure, HTTP_HOST=host, **headers)
        self.observations.append({
            "test": self._testMethodName,
            "next": destination, "post_next": post_next, "secure": secure, "host": host,
            "forwarded_host": headers.get("HTTP_X_FORWARDED_HOST"),
            "status": response.status_code, "location": response.get("Location"),
            "session_authenticated": client.session.get("_auth_user_id") == str(self.user.pk),
        })
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response["Location"], expected)
        self.assertEqual(client.session["_auth_user_id"], str(self.user.pk))
        return client

    def test_local_relative_destinations_preserve_paths_queries_and_fragments(self):
        for destination in ("/logs/?severity=high&search=two%20words", "/incidents/?status=new#activity",
                            "incidents/?status=new", "?tab=events", "#activity", "logs"):
            with self.subTest(destination=destination):
                self.post_login(destination, expected=destination)

    def test_safe_surrounding_spaces_are_normalized(self):
        self.post_login("  /logs/?severity=high  ", expected="/logs/?severity=high")

    def test_same_host_absolute_urls_and_explicit_port_are_allowed(self):
        for secure in (False, True):
            for host in ("siem.example.test", "siem.example.test:8443"):
                with self.subTest(secure=secure, host=host):
                    destination = "https://" + host + "/incidents/?status=new"
                    self.post_login(destination, expected=destination, host=host, secure=secure)
        self.post_login("http://siem.example.test/logs/", expected="http://siem.example.test/logs/")

    @override_settings(ALLOWED_HOSTS=["[::1]"])
    def test_explicit_ipv6_origin_keeps_its_allowed_port(self):
        destination = "https://[::1]:8443/logs/"
        self.post_login(destination, expected=destination, secure=True, host="[::1]:8443")

    def test_missing_empty_and_blank_next_keep_existing_dashboard_fallback(self):
        for destination in (None, "", "   "):
            with self.subTest(destination=destination):
                self.post_login(destination)

    def test_external_and_alternate_hosts_are_rejected(self):
        for destination in ("https://evil.invalid/", "https://other.example.test/logs/",
                            "https://siem.example.test.evil.invalid/", "https://user@siem.example.test/"):
            with self.subTest(destination=destination):
                self.post_login(destination)

    def test_protocol_relative_and_backslash_host_bypasses_are_rejected(self):
        for destination in ("//evil.invalid/", "///evil.invalid/", "////evil.invalid/",
                            r"\\evil.invalid/", r"/\evil.invalid/", r"https://evil.invalid\@siem.example.test/"):
            with self.subTest(destination=destination):
                self.post_login(destination)

    def test_unsafe_schemes_fall_back_instead_of_redirecting_or_raising(self):
        for destination in ("javascript:alert(1)", "data:text/html,synthetic", "vbscript:synthetic",
                            "file:///synthetic", "ftp://siem.example.test/", "https:evil.invalid"):
            with self.subTest(destination=destination):
                self.post_login(destination)

    def test_malformed_urls_fall_back(self):
        for destination in ("http:///evil.invalid/", "http://[", "https://[::1", "https:/evil.invalid/",
                            "https://siem.example.test\uff0fevil.invalid/"):
            with self.subTest(destination=destination):
                self.post_login(destination)

    def test_secure_request_rejects_http_and_schemeless_downgrades(self):
        for destination in ("http://siem.example.test/logs/", "//siem.example.test/logs/"):
            with self.subTest(destination=destination):
                self.post_login(destination, secure=True)
        self.post_login("/logs/?range=7d", expected="/logs/?range=7d", secure=True)

    def test_control_characters_are_not_normalized_into_redirects(self):
        for destination in ("\x00/logs/", "\x01https://evil.invalid/", "/lo\tgs/", "/logs/\n",
                            "/logs/\r\nLocation: https://evil.invalid/", "\x7f/logs/"):
            with self.subTest(destination=destination):
                self.post_login(destination)

    def test_host_and_port_must_match_current_origin(self):
        for host, destination in (("siem.example.test:8443", "https://siem.example.test/logs/"),
                                  ("siem.example.test:8443", "https://siem.example.test:9443/logs/"),
                                  ("siem.example.test", "https://siem.example.test:443/logs/"),
                                  ("siem.example.test", "https://127.0.0.1/logs/")):
            with self.subTest(host=host, destination=destination):
                self.post_login(destination, host=host, secure=True)

    def test_post_next_does_not_override_query_string_contract(self):
        self.post_login("/logs/", post_next="https://evil.invalid/", expected="/logs/")
        self.post_login(post_next="/logs/")
        self.post_login("https://evil.invalid/", post_next="/logs/")

    def test_arbitrary_host_under_wildcard_does_not_expand_absolute_allowlist(self):
        for allowed in (["*"], [".example.test"]):
            with self.subTest(allowed=allowed), override_settings(ALLOWED_HOSTS=allowed):
                self.post_login("https://unlisted.example.test/logs/", host="unlisted.example.test")
                self.post_login("/logs/", expected="/logs/", host="unlisted.example.test")

    def test_forwarding_headers_do_not_add_redirect_hosts(self):
        self.post_login("https://evil.invalid/", HTTP_X_FORWARDED_HOST="evil.invalid",
                        HTTP_FORWARDED='host="evil.invalid";proto=https')
        with override_settings(ALLOWED_HOSTS=["*"], USE_X_FORWARDED_HOST=True):
            self.post_login("https://evil.invalid/", HTTP_X_FORWARDED_HOST="evil.invalid")

    def test_unsafe_next_is_not_propagated_in_form_and_is_rechecked_on_post(self):
        destination = "https://evil.invalid/"
        response = self.client.get(reverse("login"), {"next": destination}, HTTP_HOST="siem.example.test")
        self.assertNotContains(response, destination)
        self.assertNotContains(response, 'name="next"')
        self.post_login(destination)

    def test_csrf_session_rotation_audit_and_tenant_navigation_are_preserved(self):
        client = Client(enforce_csrf_checks=True)
        session = client.session
        session["prelogin"] = "synthetic"
        session.save()
        old_session_key = session.session_key
        destination = "/org/settings/agents/?tenant=" + str(self.org.pk)
        url = reverse("login") + "?" + urlencode({"next": destination})
        client.get(url, secure=True, HTTP_HOST="siem.example.test")
        old_csrf = client.cookies["csrftoken"].value
        response = client.post(url, {
            "username": "Redirect-Owner@Example.Test", "password": self.password, "csrfmiddlewaretoken": old_csrf,
        }, secure=True, HTTP_HOST="siem.example.test", HTTP_REFERER="https://siem.example.test/login/",
            REMOTE_ADDR="192.0.2.55", HTTP_USER_AGENT="Synthetic redirect regression")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response["Location"], destination)
        self.assertEqual(client.session["_auth_user_id"], str(self.user.pk))
        self.assertEqual(client.session["_auth_user_backend"], "django.contrib.auth.backends.ModelBackend")
        self.assertNotEqual(client.session.session_key, old_session_key)
        self.assertNotEqual(client.cookies["csrftoken"].value, old_csrf)
        self.assertTrue(client.session.get_expire_at_browser_close())
        self.assertEqual(client.session["prelogin"], "synthetic")
        audit = SecurityLog.objects.get(source_type="auth", action="login_success")
        self.assertEqual(audit.organization_id, self.org.pk)
        self.assertEqual(audit.metadata["user_id"], self.user.pk)
        self.assertEqual(audit.src_ip, "192.0.2.55")
        self.assertEqual(audit.source_host, "siem.example.test")
        self.assertEqual(OrganizationMember.objects.get(user=self.user).role, "owner")
        self.assertFalse(OrganizationMember.objects.filter(user=self.user, organization=self.other_org).exists())
        response = client.get(destination, secure=True, HTTP_HOST="siem.example.test")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["org"].pk, self.org.pk)

    def test_missing_or_incorrect_csrf_cannot_authenticate(self):
        client = Client(enforce_csrf_checks=True)
        client.get(reverse("login"), HTTP_HOST="siem.example.test")
        for token in (None, "invalid", secrets.token_hex(16)):
            data = {"username": "Redirect-Owner@Example.Test", "password": self.password}
            if token is not None:
                data["csrfmiddlewaretoken"] = token
            response = client.post(reverse("login"), data, HTTP_HOST="siem.example.test")
            self.assertEqual(response.status_code, 403)
            self.assertNotIn("_auth_user_id", client.session)
        self.assertFalse(SecurityLog.objects.filter(action="login_success").exists())

    def test_invalid_credentials_keep_form_failure_and_security_warning(self):
        with self.assertLogs("apps.core.views", level="WARNING") as logs:
            response = self.client.post(reverse("login") + "?next=https://evil.invalid/", {
                "username": self.user.email, "password": secrets.token_urlsafe(24),
            }, HTTP_HOST="siem.example.test")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("Location", response)
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertContains(response, "Invalid username or password.")
        self.assertTrue(any("Failed login attempt" in record for record in logs.output))
        self.assertFalse(SecurityLog.objects.filter(action="login_success").exists())

    def test_case_insensitive_lookup_keeps_generic_failure_and_audit(self):
        inactive_email = "inactive@example.test"
        get_user_model().objects.create_user(username="inactive", email=inactive_email,
                                             password=self.password, is_active=False)
        cases = (
            ("Redirect-Owner@Example.Test", secrets.token_urlsafe(24)),
            ("Missing@Example.Test", self.password),
            ("Inactive@Example.Test", self.password),
        )
        for email, password in cases:
            with self.subTest(email=email):
                self.assert_rejected_login(email, password)

    def test_case_insensitive_collision_rejects_even_an_exact_match(self):
        collision = "Redirect-Owner@example.test"
        # An inactive row still makes the identifier ambiguous.
        get_user_model().objects.create_user(username="collision", email=collision,
                                             password=self.password, is_active=False)
        for email in (self.user.email, collision):
            with self.subTest(email=email):
                self.assert_rejected_login(email, self.password)

    def assert_rejected_login(self, email, password):
        client = Client()
        with self.assertLogs("apps.core.views", level="WARNING") as logs:
            response = client.post(reverse("login"), {"username": email, "password": password},
                                   HTTP_HOST="siem.example.test", REMOTE_ADDR="192.0.2.55")
        self.assertContains(response, "Invalid username or password.")
        errors = response.context["form"].non_field_errors().as_data()
        self.assertEqual([error.code for error in errors], ["invalid_login"])
        self.assertNotIn("_auth_user_id", client.session)
        self.assertFalse(SecurityLog.objects.filter(action="login_success").exists())
        self.assertEqual(len(logs.records), 1)
        self.assertIn("Failed login attempt", logs.output[0])
        self.assertIn("192.0.2.55", logs.output[0])
        self.assertNotIn(email, logs.output[0])
        self.assertNotIn(password, logs.output[0])

    def source_login(self, peer, *, expected=302, username=None, password=None, headers=None):
        client = PeerlessClient(enforce_csrf_checks=True) if peer == "missing" else Client(enforce_csrf_checks=True)
        client.get(reverse("login"), secure=True, HTTP_HOST="siem.example.test")
        session = client.session
        session["prelogin"] = "synthetic"
        session.save()
        old_key = session.session_key
        csrf = client.cookies["csrftoken"].value
        extra = {} if peer == "missing" else {"REMOTE_ADDR": peer}
        with transaction.atomic():
            response = client.post(reverse("login") + "?next=/logs/", {
                "username": username or self.user.email, "password": password or self.password,
                "csrfmiddlewaretoken": csrf,
            }, secure=True, HTTP_HOST="siem.example.test", HTTP_REFERER="https://siem.example.test/login/",
                **extra, **(headers or {}))
        self.source_observations.append({
            "test": self._testMethodName, "peer_present": "REMOTE_ADDR" in response.wsgi_request.META,
            "status": response.status_code, "location": response.get("Location"),
            "authenticated": bool(client.session.get("_auth_user_id")),
            "session_key_rotated": client.session.session_key != old_key,
            "csrf_cookie_rotated": client.cookies["csrftoken"].value != csrf,
            "prelogin_preserved": client.session.get("prelogin") == "synthetic",
            "stored_sources": list(SecurityLog.objects.filter(action="login_success").values_list("src_ip", flat=True)),
        })
        self.assertEqual(response.status_code, expected)
        self.assertEqual(client.session["prelogin"], "synthetic")
        if expected == 302:
            self.assertEqual(response["Location"], "/logs/")
            self.assertTrue(client.session.get("_auth_user_id") == str(self.user.pk), "Login identity changed")
            self.assertTrue(client.session.session_key != old_key, "Login did not rotate the session key")
            self.assertTrue(client.cookies["csrftoken"].value != csrf, "Login did not rotate CSRF")
            self.assertTrue(client.session.get_expire_at_browser_close())
        else:
            self.assertNotIn("_auth_user_id", client.session)
            self.assertTrue(client.session.session_key == old_key, "Rejected login changed the session key")
        return response

    def test_source_attribution_uses_canonical_direct_ipv4_and_ipv6(self):
        for peer, expected in (("192.0.2.60", "192.0.2.60"),
                               ("2001:0DB8:0000:0000:0000:0000:0000:0060", "2001:db8::60"),
                               ("::ffff:192.0.2.60", "::ffff:192.0.2.60")):
            with self.subTest(family="IPv6" if ":" in peer else "IPv4"):
                self.source_login(peer)
                event = SecurityLog.objects.filter(action="login_success").latest("timestamp")
                self.assertEqual(event.src_ip, expected)
                self.assertEqual(event.organization_id, self.org.pk)
                self.assertEqual(event.metadata, {"event": "login_success", "user_id": self.user.pk})

    def test_source_attribution_ignores_all_untrusted_forwarded_headers(self):
        for forwarded in ("198.51.100.99", "198.51.100.99, 203.0.113.44", "A3_FORWARDED_FAKE"):
            with self.subTest(kind="list" if "," in forwarded else "single"):
                self.source_login("192.0.2.60", headers={
                    "HTTP_X_FORWARDED_FOR": forwarded, "HTTP_X_REAL_IP": "203.0.113.99",
                    "HTTP_FORWARDED": 'for="203.0.113.98";proto=https',
                })
                event = SecurityLog.objects.filter(action="login_success").latest("timestamp")
                self.assertEqual(event.src_ip, "192.0.2.60")
                self.assertFalse(SecurityLog.objects.filter(src_ip="198.51.100.99").exists())

    def test_source_attribution_invalid_or_missing_peer_keeps_login_and_safe_event(self):
        for peer in ("A3_PEER_FAKE", "", None, "missing", "192.0.2.60:443", "192.0.2.60/24",
                     "fe80::1%A3_SCOPE_FAKE", " 192.0.2.60 ", 3221226044):
            with self.subTest(kind=type(peer).__name__):
                with self.assertLogs("apps.core.views", level="WARNING") as logs:
                    self.source_login(peer, headers={"HTTP_X_FORWARDED_FOR": "198.51.100.99"})
                self.assertFalse(SecurityLog.objects.filter(action="login_success").exists())
                self.assertIn("login_success", logs.output[0])
                self.assertIn("invalid_peer", logs.output[0])
                self.assertNotIn("A3_PEER_FAKE", "\n".join(logs.output))
                self.assertNotIn("A3_SCOPE_FAKE", "\n".join(logs.output))
                self.assertNotIn("198.51.100.99", "\n".join(logs.output))

    def test_source_attribution_invalid_peer_never_fabricates_a_tenant(self):
        OrganizationMember.objects.filter(user=self.user).delete()
        with self.assertLogs("apps.core.views", level="WARNING") as logs:
            self.source_login("missing")
        self.assertFalse(SecurityLog.objects.exists())
        self.assertFalse(OrganizationMember.objects.filter(user=self.user).exists())
        self.assertIn("invalid_peer", logs.output[0])

    def test_source_attribution_does_not_change_rejected_password_or_account_eligibility(self):
        inactive = get_user_model().objects.create_user(username="source-inactive", email="source-inactive@example.test",
                                                       password=self.password, is_active=False)
        cases = [(self.user.email, "A3_WRONG_PASSWORD_FAKE"), (inactive.email, self.password)]
        for username, password in cases:
            with self.subTest(case="inactive" if username == inactive.email else "password"), \
                    self.assertLogs("apps.core.views", level="WARNING") as logs:
                self.source_login("A3_PEER_FAKE", expected=200, username=username, password=password,
                                  headers={"HTTP_X_FORWARDED_FOR": "A3_FORWARDED_FAKE"})
                self.assertIn("Failed login attempt", logs.output[0])
                for value in (username, password, "A3_PEER_FAKE", "A3_FORWARDED_FAKE"):
                    self.assertFalse(value in "\n".join(logs.output), "Rejected login logged untrusted data")
        get_user_model().objects.create_user(username="source-collision", email="Redirect-Owner@example.test",
                                             password=self.password, is_active=False)
        with self.assertLogs("apps.core.views", level="WARNING"):
            self.source_login("192.0.2.60", expected=200, headers={"HTTP_X_FORWARDED_FOR": "198.51.100.99"})
        self.assertFalse(SecurityLog.objects.filter(action="login_success").exists())

    def test_source_attribution_audit_exception_keeps_session_and_safe_diagnostics(self):
        marker = "A3_EXCEPTION_FAKE"
        with patch.object(SecurityLog.objects, "create", side_effect=RuntimeError(marker)), \
                self.assertLogs("apps.core.views", level="WARNING") as logs:
            self.source_login("192.0.2.60", headers={"HTTP_AUTHORIZATION": "Bearer A3_AUTH_FAKE",
                                                     "HTTP_X_FORWARDED_FOR": "A3_FORWARDED_FAKE"})
        self.assertFalse(SecurityLog.objects.exists())
        self.assertIn("RuntimeError", logs.output[0])
        for value in (marker, self.user.email, self.password, "A3_AUTH_FAKE", "A3_FORWARDED_FAKE"):
            self.assertFalse(value in "\n".join(logs.output), "Audit exception exposed untrusted data")

    def test_source_attribution_database_error_does_not_break_session_storage(self):
        create = SecurityLog.objects.create

        def invalid_insert(**fields):
            return create(**{**fields, "src_ip": "A3_DATABASE_ERROR_FAKE"})

        with patch.object(SecurityLog.objects, "create", side_effect=invalid_insert), \
                self.assertLogs("apps.core.views", level="WARNING") as logs:
            self.source_login("192.0.2.60")
        self.assertFalse(SecurityLog.objects.exists())
        self.assertIn("DataError", logs.output[0])
        self.assertNotIn("A3_DATABASE_ERROR_FAKE", "\n".join(logs.output))

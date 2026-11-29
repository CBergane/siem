"""Real account responses must share the custom login's redirect boundary."""
import secrets
import time
from urllib.parse import urlencode

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.sessions.models import Session
from django.core import mail
from django.core import signing
from django.core.cache import cache
from django.test import Client, RequestFactory, TestCase, override_settings
from django.urls import reverse

from allauth.account.adapter import get_adapter
from allauth.account import app_settings
from allauth.account.forms import default_token_generator
from allauth.account.models import EmailAddress, EmailConfirmationHMAC
from allauth.account.utils import user_pk_to_url_str
from allauth.account.views import PasswordResetFromKeyView, PasswordResetView
from allauth.core.context import request_context
from allauth.socialaccount import providers

from apps.logs.models import SecurityLog
from apps.organizations.models import Organization, OrganizationMember


@override_settings(ALLOWED_HOSTS=["siem.example.test"], ENABLE_GEO_LOOKUP=False,
                   EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
class EmailConfirmationSessionTests(TestCase):
    observations = []

    @classmethod
    def setUpTestData(cls):
        users = get_user_model()
        cls.user_a = users.objects.create_user(username="confirmation-a", email=f"a-{secrets.token_hex(6)}@example.test")
        cls.user_b = users.objects.create_user(username="confirmation-b", email=f"b-{secrets.token_hex(6)}@example.test")
        cls.address_a = EmailAddress.objects.create(user=cls.user_a, email=cls.user_a.email, primary=True)
        cls.address_b = EmailAddress.objects.create(user=cls.user_b, email=cls.user_b.email, primary=True)
        org = Organization.objects.create(name="Synthetic confirmation tenant", slug="confirmation-tenant")
        OrganizationMember.objects.create(user=cls.user_a, organization=org, role="owner")

    def setUp(self):
        cache.clear()

    def account_state(self):
        return (
            list(get_user_model().objects.order_by("pk").values()),
            list(EmailAddress.objects.order_by("pk").values()),
            list(OrganizationMember.objects.order_by("pk").values()),
        )

    def browser(self, actor):
        client = Client(enforce_csrf_checks=True)
        if actor != "anonymous":
            client.force_login(self.user_a if actor == "cross" else self.user_b)
        # This public form provides a real CSRF cookie without visiting confirmation.
        response = client.get(reverse("account_reset_password"), secure=True, HTTP_HOST="siem.example.test")
        self.assertEqual(response.status_code, 200)
        session = client.session
        session["a2_marker"] = "preserve"
        session.save()
        return client

    def confirmation_path(self, kind="valid"):
        if kind == "invalid":
            key = "invalid-confirmation-key"
        elif kind == "expired":
            class ExpiredSigner(signing.TimestampSigner):
                def timestamp(self):
                    age = 86400 * (app_settings.EMAIL_CONFIRMATION_EXPIRE_DAYS + 1)
                    return signing.b62_encode(int(time.time()) - age)
            key = ExpiredSigner(salt=app_settings.SALT).sign_object(self.address_b.pk)
        else:
            key = EmailConfirmationHMAC(self.address_b).key
        return reverse("account_confirm_email", args=[key])

    def safe_read(self, method, actor, kind="valid", *, ajax=False):
        client = self.browser(actor)
        before = dict(client.session)
        old_key = client.session.session_key
        old_row = Session.objects.get(session_key=old_key).session_data
        old_csrf = client.cookies["csrftoken"].value
        state = self.account_state()
        headers = {"HTTP_X_REQUESTED_WITH": "XMLHttpRequest"} if ajax else {}
        response = getattr(client, method.lower())(self.confirmation_path(kind), secure=True,
                                                  HTTP_HOST="siem.example.test", **headers)
        unchanged_key = client.session.session_key == old_key
        unchanged_data = dict(client.session) == before
        row_preserved = Session.objects.filter(session_key=old_key, session_data=old_row).exists()
        unchanged_accounts = self.account_state() == state
        self.observations.append({
            "test": self._testMethodName, "method": method, "actor": actor, "key_kind": kind,
            "ajax": ajax, "status": response.status_code, "location": response.get("Location"),
            "session_key_unchanged": unchanged_key, "session_data_unchanged": unchanged_data,
            "session_row_preserved": row_preserved,
            "csrf_cookie_unchanged": client.cookies["csrftoken"].value == old_csrf,
            "authenticated_after": bool(client.session.get("_auth_user_id")),
            "account_email_membership_state_unchanged": unchanged_accounts,
        })
        self.assertEqual(response.status_code, 400 if ajax and kind != "valid" else 200)
        self.assertNotIn("Location", response)
        self.assertTrue(unchanged_accounts, "GET/HEAD changed account, email or tenant state")
        self.assertTrue(unchanged_key, "GET/HEAD changed the session key")
        self.assertTrue(unchanged_data, "GET/HEAD changed session data or identity")
        self.assertTrue(row_preserved, "GET/HEAD replaced or deleted the session row")
        self.assertTrue(client.cookies["csrftoken"].value == old_csrf, "GET/HEAD changed the CSRF cookie")
        if not ajax:
            self.assertEqual(bool(response.context["confirmation"]), kind == "valid")
        if method == "HEAD":
            self.assertEqual(response.content, b"")

    def test_cross_account_get_preserves_session_and_verification(self):
        self.safe_read("GET", "cross")

    def test_cross_account_head_preserves_session_and_verification(self):
        self.safe_read("HEAD", "cross")

    def test_same_account_get_and_head_preserve_session_and_verification(self):
        for method in ("GET", "HEAD"):
            with self.subTest(method=method):
                self.safe_read(method, "same")

    def test_anonymous_get_and_head_preserve_session_without_verification(self):
        for method in ("GET", "HEAD"):
            with self.subTest(method=method):
                self.safe_read(method, "anonymous")

    def test_invalid_and_expired_keys_keep_safe_errors_and_session(self):
        for kind in ("invalid", "expired"):
            for method in ("GET", "HEAD"):
                for actor in ("cross", "same", "anonymous"):
                    with self.subTest(kind=kind, method=method, actor=actor):
                        self.safe_read(method, actor, kind)

    def test_invalid_ajax_key_keeps_bad_request_and_session(self):
        self.safe_read("GET", "cross", "invalid", ajax=True)

    def confirmation_post(self, actor, destination, *, csrf="valid", kind="valid"):
        client = self.browser(actor)
        old_key = client.session.session_key
        before = dict(client.session)
        state = self.account_state()
        path = self.confirmation_path(kind) + "?" + urlencode({"next": destination})
        data = {"next": destination}
        if csrf != "missing":
            data["csrfmiddlewaretoken"] = (client.cookies["csrftoken"].value
                                           if csrf == "valid" else "invalid-csrf")
        response = client.post(path, data, secure=True, HTTP_HOST="siem.example.test",
                               HTTP_REFERER="https://siem.example.test/")
        self.address_b.refresh_from_db()
        self.observations.append({
            "test": self._testMethodName, "method": "POST", "actor": actor, "key_kind": kind,
            "csrf": csrf, "status": response.status_code, "location": response.get("Location"),
            "session_key_unchanged": client.session.session_key == old_key,
            "session_data_unchanged": dict(client.session) == before,
            "old_session_row_exists": Session.objects.filter(session_key=old_key).exists(),
            "authenticated_after": bool(client.session.get("_auth_user_id")),
            "target_verified": self.address_b.verified,
            "target_has_tenant_membership": OrganizationMember.objects.filter(user=self.user_b).exists(),
        })
        if csrf != "valid" or kind != "valid":
            self.assertEqual(response.status_code, 403 if csrf != "valid" else 404)
            self.assertTrue(self.account_state() == state, "Rejected POST changed account state")
            self.assertTrue(dict(client.session) == before, "Rejected POST changed the session")
            self.assertTrue(client.session.session_key == old_key, "Rejected POST rotated the session")
            return
        self.assertRedirects(response, "/dashboard/" if actor == "same" else "/login/",
                             fetch_redirect_response=False)
        self.assertTrue(self.address_b.verified)
        for address in state[1]:
            if address["id"] == self.address_b.pk:
                address["verified"] = True
        self.assertTrue(self.account_state() == state, "POST changed more than the target verification flag")
        self.assertFalse(OrganizationMember.objects.filter(user=self.user_b).exists())
        self.assertFalse(get_user_model().objects.filter(is_staff=True).exists())
        self.assertFalse(get_user_model().objects.filter(is_superuser=True).exists())
        if actor == "cross":
            self.assertNotIn("_auth_user_id", client.session)
            self.assertNotIn("a2_marker", client.session)
            self.assertFalse(Session.objects.filter(session_key=old_key).exists())
        else:
            self.assertTrue(client.session.session_key == old_key, "POST unexpectedly rotated the session")
            self.assertEqual(client.session["a2_marker"], "preserve")
            if actor == "same":
                self.assertTrue(client.session.get("_auth_user_id") == str(self.user_b.pk),
                                "Same-account POST changed the authenticated identity")
            else:
                self.assertNotIn("_auth_user_id", client.session)

    def test_missing_or_invalid_csrf_cannot_confirm_or_change_session(self):
        for csrf in ("missing", "invalid"):
            with self.subTest(csrf=csrf):
                self.confirmation_post("cross", "/logs/", csrf=csrf)

    def test_invalid_or_expired_post_cannot_confirm_or_change_session(self):
        for kind in ("invalid", "expired"):
            with self.subTest(kind=kind):
                self.confirmation_post("cross", "/logs/", kind=kind)

    def test_confirmation_post_preserves_cross_account_logout(self):
        self.confirmation_post("cross", "/logs/")

    def test_confirmation_post_preserves_same_account_session(self):
        self.confirmation_post("same", "/logs/")

    def test_confirmation_post_does_not_log_in_anonymous_user(self):
        self.confirmation_post("anonymous", "/logs/")

    def test_confirmation_post_rejects_external_destination(self):
        self.confirmation_post("same", "https://attacker.invalid/")

    def test_confirmation_post_rejects_https_downgrade(self):
        self.confirmation_post("same", "http://siem.example.test/logs/")


@override_settings(ALLOWED_HOSTS=["siem.example.test", "other.example.test"], ENABLE_GEO_LOOKUP=False)
class AllauthRedirectSecurityTests(TestCase):
    observations = []

    @classmethod
    def setUpTestData(cls):
        cls.password = secrets.token_urlsafe(32)
        cls.user = get_user_model().objects.create_user(
            email="account-owner@example.test", username="account-owner", password=cls.password,
        )
        cls.org = Organization.objects.create(name="Fictional account tenant", slug="account-tenant")
        cls.foreign_org = Organization.objects.create(name="Foreign account tenant", slug="foreign-account-tenant")
        OrganizationMember.objects.create(user=cls.user, organization=cls.org, role="owner")
        EmailAddress.objects.create(user=cls.user, email=cls.user.email, primary=True, verified=True)

    def setUp(self):
        cache.clear()

    def post(self, name, data, *, destination=None, expected="/dashboard/", client=None,
             secure=True, host="siem.example.test", **headers):
        client = client or Client(enforce_csrf_checks=True)
        path = reverse(name)
        if destination is not None:
            path += "?" + urlencode({"next": destination})
        response = client.get(path, secure=secure, HTTP_HOST=host, **headers)
        self.assertEqual(response.status_code, 200)
        token = client.cookies["csrftoken"].value
        effective_host = headers.get("HTTP_X_FORWARDED_HOST", host) if settings.USE_X_FORWARDED_HOST else host
        response = client.post(path, {**data, "csrfmiddlewaretoken": token}, secure=secure,
                               HTTP_HOST=host, HTTP_REFERER=("https://" if secure else "http://") + effective_host + "/",
                               **headers)
        self.observations.append({"test": self._testMethodName, "flow": name,
                                  "query_next": destination, "post_next": data.get("next"),
                                  "secure": secure, "host": host, "status": response.status_code,
                                  "location": response.get("Location")})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response["Location"], expected)
        return client

    def login(self, destination=None, **kwargs):
        data = {"login": self.user.email, "password": self.password}
        post_next = kwargs.pop("post_next", None)
        if post_next is not None:
            data["next"] = post_next
        if kwargs.pop("remember", False):
            data["remember"] = "on"
        client = self.post("account_login", data, destination=destination, **kwargs)
        self.assertEqual(client.session["_auth_user_id"], str(self.user.pk))
        return client

    def authenticated(self, user=None):
        client = Client(enforce_csrf_checks=True)
        client.force_login(user or self.user)
        return client

    def test_local_paths_queries_and_fragments_remain_valid(self):
        for value in ("/incidents/?org=account-tenant#activity", "?tab=events", "#activity", "logs"):
            with self.subTest(value=value):
                self.login(value, expected=value)

    def test_current_authority_https_and_explicit_port(self):
        for host in ("siem.example.test", "siem.example.test:8443"):
            value = "https://" + host + "/incidents/?status=new"
            with self.subTest(host=host):
                self.login(value, host=host, expected=value)

    def test_insecure_request_retains_existing_safe_http_and_schemeless_behavior(self):
        for value in ("http://siem.example.test/logs/", "//siem.example.test/logs/"):
            with self.subTest(value=value):
                self.login(value, secure=False, expected=value)

    def test_missing_empty_and_blank_next_use_existing_fallback(self):
        for value in (None, "", "   "):
            with self.subTest(value=value):
                self.login(value)

    def test_external_hosts_suffixes_and_userinfo_are_rejected(self):
        for value in ("https://attacker.invalid/", "https://siem.example.test.attacker.invalid/",
                      "https://user@siem.example.test/", "//attacker.invalid/"):
            with self.subTest(value=value):
                self.login(value)

    def test_alternate_allowed_host_is_not_a_redirect_authority(self):
        self.login("https://other.example.test/incidents/")

    def test_wildcard_and_suffix_host_admission_do_not_expand_redirects(self):
        for allowed in (["*"], [".example.test"]):
            with self.subTest(allowed=allowed), override_settings(ALLOWED_HOSTS=allowed):
                self.login("https://unlisted.example.test/logs/", host="unlisted.example.test")
                self.login("/logs/", host="unlisted.example.test", expected="/logs/")

    def test_secure_request_rejects_http_and_schemeless_downgrade(self):
        for value in ("http://siem.example.test/logs/", "//siem.example.test/logs/"):
            with self.subTest(value=value):
                self.login(value)

    def test_malformed_urls_backslashes_and_unsafe_schemes(self):
        for value in ("http://[", "https://[::1", "http:///attacker.invalid/", "https:/attacker.invalid/",
                      "https://siem.example.test\uff0fattacker.invalid/", r"\\attacker.invalid/",
                      r"/\attacker.invalid/", r"https://attacker.invalid\@siem.example.test/",
                      "javascript:alert(1)", "data:text/html,synthetic", "ftp://siem.example.test/"):
            with self.subTest(value=value):
                self.login(value)

    def test_control_characters_are_rejected_before_normalization(self):
        for value in ("/lo\tgs/", "/logs/\n", "\x00/logs/", "\x01/logs/", "\x7f/logs/",
                      "/logs/\r\nLocation: https://attacker.invalid/"):
            with self.subTest(value=value):
                self.login(value)

    def test_host_and_port_must_match_the_current_authority(self):
        for host, value in (("siem.example.test:8443", "https://siem.example.test/logs/"),
                            ("siem.example.test:8443", "https://siem.example.test:9443/logs/"),
                            ("siem.example.test", "https://siem.example.test:443/logs/"),
                            ("siem.example.test", "https://127.0.0.1/logs/")):
            with self.subTest(host=host, value=value):
                self.login(value, host=host)

    @override_settings(ALLOWED_HOSTS=["[::1]"])
    def test_explicit_ipv6_authority_preserves_its_port(self):
        value = "https://[::1]:8443/logs/"
        self.login(value, host="[::1]:8443", expected=value)

    def test_forwarding_headers_do_not_add_redirect_authorities(self):
        self.login("https://attacker.invalid/", HTTP_X_FORWARDED_HOST="attacker.invalid",
                   HTTP_FORWARDED='host="attacker.invalid";proto=https')
        with override_settings(ALLOWED_HOSTS=["*"], USE_X_FORWARDED_HOST=True):
            self.login("https://attacker.invalid/", HTTP_X_FORWARDED_HOST="attacker.invalid")

    def test_allauth_keeps_post_then_get_selection_and_validates_selected_value(self):
        self.login("/incidents/", post_next="/logs/", expected="/logs/")
        self.login("/incidents/", post_next="https://attacker.invalid/")
        self.login("/incidents/", post_next="http://siem.example.test/logs/")
        self.login("/incidents/", post_next="", expected="/incidents/")
        self.login("/incidents/", post_next="   ")
        self.login(post_next="/logs/", expected="/logs/")

    def test_csrf_session_rotation_remember_and_tenant_access_are_preserved(self):
        client = Client(enforce_csrf_checks=True)
        session = client.session
        session["prelogin"] = "synthetic"
        session.save()
        previous_key = session.session_key
        client.get(reverse("account_login"), secure=True, HTTP_HOST="siem.example.test")
        previous_csrf = client.cookies["csrftoken"].value
        destination = "/org/settings/agents/?org=" + self.org.slug
        self.login(destination, expected=destination, client=client)
        self.assertNotEqual(client.session.session_key, previous_key)
        self.assertNotEqual(client.cookies["csrftoken"].value, previous_csrf)
        self.assertEqual(client.session["prelogin"], "synthetic")
        self.assertTrue(client.session.get_expire_at_browser_close())
        response = client.get(destination, secure=True, HTTP_HOST="siem.example.test")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["org"].pk, self.org.pk)
        self.assertEqual(client.get("/org/settings/agents/?org=" + self.foreign_org.slug,
                                    secure=True, HTTP_HOST="siem.example.test").status_code, 403)
        self.assertEqual(OrganizationMember.objects.get(user=self.user).role, "owner")
        self.assertFalse(SecurityLog.objects.filter(action="login_success", source_type="auth").exists())
        remembered = self.login(remember=True)
        self.assertFalse(remembered.session.get_expire_at_browser_close())
        self.assertEqual(remembered.session.get_expiry_age(), settings.SESSION_COOKIE_AGE)

    def test_missing_csrf_and_invalid_credentials_cannot_log_in(self):
        client = Client(enforce_csrf_checks=True)
        client.get(reverse("account_login"), secure=True, HTTP_HOST="siem.example.test")
        response = client.post(reverse("account_login"), {"login": self.user.email, "password": self.password},
                               secure=True, HTTP_HOST="siem.example.test", HTTP_REFERER="https://siem.example.test/")
        self.assertEqual(response.status_code, 403)
        self.assertNotIn("_auth_user_id", client.session)
        response = client.post(reverse("account_login"), {"login": self.user.email,
                               "password": secrets.token_urlsafe(32), "csrfmiddlewaretoken": client.cookies["csrftoken"].value},
                               secure=True, HTTP_HOST="siem.example.test", HTTP_REFERER="https://siem.example.test/")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("Location", response)
        self.assertNotIn("_auth_user_id", client.session)

    def test_authenticated_account_login_get_uses_the_same_boundary(self):
        client = self.authenticated()
        for value, expected in (("/incidents/", "/incidents/"), ("http://siem.example.test/", "/dashboard/")):
            response = client.get(reverse("account_login"), {"next": value}, secure=True, HTTP_HOST="siem.example.test")
            self.assertEqual(response.status_code, 302)
            self.assertEqual(response["Location"], expected)

    def test_logout_preserves_safe_next_and_its_own_fallback(self):
        for value, expected in (("/landing/?view=public", "/landing/?view=public"),
                                ("http://siem.example.test/", "/"), ("https://attacker.invalid/", "/")):
            with self.subTest(value=value):
                client = self.post("account_logout", {"next": value}, client=self.authenticated(), expected=expected)
                self.assertNotIn("_auth_user_id", client.session)

    def test_public_signup_keeps_policy_privileges_and_validated_next(self):
        for value, expected in (("/landing/?signup=complete", "/landing/?signup=complete"),
                                ("http://siem.example.test/", "/dashboard/")):
            with self.subTest(value=value):
                address = "fictional-signup-" + secrets.token_hex(6) + "@example.test"
                password = secrets.token_urlsafe(32)
                client = self.post("account_signup", {"email": address, "password1": password,
                                   "password2": password, "next": value}, expected=expected)
                user = get_user_model().objects.get(email=address)
                self.assertEqual(client.session["_auth_user_id"], str(user.pk))
                self.assertTrue(user.is_active)
                self.assertFalse(user.is_staff or user.is_superuser)
                self.assertFalse(OrganizationMember.objects.filter(user=user).exists())
                self.assertFalse(EmailAddress.objects.get(user=user).verified)
        self.assertEqual(settings.ACCOUNT_EMAIL_VERIFICATION, "optional")
        self.assertEqual(settings.AUTHENTICATION_BACKENDS, ["django.contrib.auth.backends.ModelBackend"])
        self.assertEqual(providers.registry.get_class_list(), [])
        self.assertEqual(len(mail.outbox), 2)

    def test_reauthentication_preserves_its_selected_next_and_fallback(self):
        # Exercise the existing valid blank-username state; the known identifier issue is separate.
        self.user.username = ""
        self.user.save(update_fields=["username"])
        for value, expected in (("/incidents/?status=new", "/incidents/?status=new"),
                                ("http://siem.example.test/", "/dashboard/")):
            with self.subTest(value=value):
                self.post("account_reauthenticate", {"password": self.password, "next": value},
                          client=self.authenticated(), expected=expected)

    def test_password_change_retains_internal_success_and_current_session(self):
        password = secrets.token_urlsafe(32)
        client = self.post("account_change_password", {"oldpassword": self.password,
                           "password1": password, "password2": password, "next": "https://attacker.invalid/"},
                           client=self.authenticated(), expected="/accounts/password/change/")
        self.assertEqual(client.session["_auth_user_id"], str(self.user.pk))
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(password))

    def test_password_set_keeps_internal_success_for_passwordless_user(self):
        user = get_user_model().objects.create_user(email="fictional-passwordless@example.test", username="fictional-passwordless")
        password = secrets.token_urlsafe(32)
        client = self.post("account_set_password", {"password1": password, "password2": password,
                           "next": "http://siem.example.test/"}, client=self.authenticated(user),
                           expected="/accounts/password/change/")
        self.assertEqual(client.session["_auth_user_id"], str(user.pk))
        user.refresh_from_db()
        self.assertTrue(user.check_password(password))

    def test_email_management_keeps_its_internal_success_and_primary_identity(self):
        address = "fictional-alias@example.test"
        self.post("account_email", {"action_add": "1", "email": address, "next": "https://attacker.invalid/"},
                  client=self.authenticated(), expected="/accounts/email/")
        self.assertFalse(EmailAddress.objects.get(user=self.user, email=address).verified)
        self.user.refresh_from_db()
        self.assertEqual(self.user.email, "account-owner@example.test")
        self.assertEqual(len(mail.outbox), 1)

    def test_password_reset_default_redirect_selectors_remain_local(self):
        request = RequestFactory().get("/accounts/confirm-email/", {"next": "https://attacker.invalid/"},
                                       secure=True, HTTP_HOST="siem.example.test")
        request.user = self.user
        with request_context(request):
            reset = PasswordResetView(); reset.setup(request)
            self.assertEqual(str(reset.get_success_url()), "/accounts/password/reset/done/")
            from_key = PasswordResetFromKeyView(); from_key.setup(request)
            self.assertEqual(str(from_key.get_success_url()), "/accounts/password/reset/key/done/")
            self.assertTrue(get_adapter().is_open_for_signup(request))

    def test_confirmation_completion_preserves_internal_redirect_and_session(self):
        for i, destination in enumerate((None, "/logs/", "https://attacker.invalid/")):
            with self.subTest(destination=destination):
                address = EmailAddress.objects.create(user=self.user, email=f"confirm-{i}@example.test")
                client = self.authenticated()
                client.get(reverse("account_email"), secure=True, HTTP_HOST="siem.example.test")
                path = reverse("account_confirm_email", args=[EmailConfirmationHMAC(address).key])
                if destination is not None:
                    path += "?" + urlencode({"next": destination})
                response = client.post(path, {"csrfmiddlewaretoken": client.cookies["csrftoken"].value},
                                       secure=True, HTTP_HOST="siem.example.test",
                                       HTTP_REFERER="https://siem.example.test/")
                self.assertRedirects(response, "/dashboard/", fetch_redirect_response=False)
                self.assertEqual(client.session["_auth_user_id"], str(self.user.pk))
                address.refresh_from_db()
                self.assertTrue(address.verified)
                self.observations.append({"test": self._testMethodName, "flow": "account_confirm_email",
                                          "status": response.status_code, "location": response["Location"],
                                          "token_path_recorded": False})
        self.user.refresh_from_db()
        self.assertEqual(self.user.email, "account-owner@example.test")

    def test_password_reset_completion_keeps_internal_redirect_without_auto_login(self):
        client = self.post("account_reset_password", {"email": self.user.email, "next": "https://attacker.invalid/"},
                           expected="/accounts/password/reset/done/")
        self.assertEqual(len(mail.outbox), 1)
        path = reverse("account_reset_password_from_key", kwargs={"uidb36": user_pk_to_url_str(self.user),
                                                                  "key": default_token_generator.make_token(self.user)})
        response = client.get(path, secure=True, HTTP_HOST="siem.example.test")
        form_path = reverse("account_reset_password_from_key", kwargs={"uidb36": user_pk_to_url_str(self.user),
                                                                       "key": "set-password"})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response["Location"], form_path)
        response = client.get(form_path, secure=True, HTTP_HOST="siem.example.test")
        self.assertEqual(response.status_code, 200)
        password = secrets.token_urlsafe(32)
        response = client.post(form_path + "?next=http://siem.example.test/",
                               {"password1": password, "password2": password,
                                "csrfmiddlewaretoken": client.cookies["csrftoken"].value},
                               secure=True, HTTP_HOST="siem.example.test", HTTP_REFERER="https://siem.example.test/")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response["Location"], "/accounts/password/reset/key/done/")
        self.assertNotIn("_auth_user_id", client.session)
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(password))
        self.observations.append({"test": self._testMethodName, "flow": "account_reset_password_from_key",
                                  "status": response.status_code, "location": response["Location"],
                                  "token_path_recorded": False})

"""Opt-in unified audit tests against disposable PostgreSQL (and composed Redis)."""
import io
import json
import logging
import os
import secrets
import unittest
import uuid
from types import SimpleNamespace
from unittest.mock import patch

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.db import connection, transaction
from django.http import HttpResponse
from django.test import Client, TestCase, override_settings
from django.utils import timezone

from apps.logs.models import SecurityLog
from apps.organizations.models import Organization, OrganizationMember


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__()
        self.messages = []

    def emit(self, record):
        self.messages.append(record.getMessage())


@unittest.skipUnless(os.environ.get("SIEM_THROTTLE_TEST_OPERATOR_URL"), "requires approved isolated PostgreSQL/Redis lab")
@override_settings(AUTH_AUDIT_ENABLED=True, AUTH_THROTTLE_ENABLED=False, ALLOWED_HOSTS=["siem.example.test"],
                   ENABLE_GEO_LOOKUP=False, EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
class AuthenticationAuditTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.password = secrets.token_urlsafe(24)
        User = get_user_model()
        cls.user = User.objects.create_user(email="member-" + secrets.token_hex(6) + "@example.test", username="member", password=cls.password)
        cls.staff = User.objects.create_user(email="staff-" + secrets.token_hex(6) + "@example.test", username="staff", password=cls.password, is_staff=True)
        cls.org = Organization.objects.create(name="Audit own tenant", slug="audit-own")
        cls.membership = OrganizationMember.objects.create(user=cls.user, organization=cls.org, role="readonly")

    def setUp(self):
        cache.clear()
        self.capture = _Capture()
        self.logger = logging.getLogger("siem.auth_audit")
        old_level = self.logger.level
        self.logger.setLevel(logging.INFO)
        self.logger.addHandler(self.capture)
        self.addCleanup(self.logger.removeHandler, self.capture)
        self.addCleanup(self.logger.setLevel, old_level)

    def browser(self, route="/login/", **kwargs):
        client = Client(enforce_csrf_checks=True, HTTP_HOST="siem.example.test")
        self.assertEqual(client.get(route, **kwargs).status_code, 200)
        return client

    def post(self, client, route="/login/", user=None, password=None, **kwargs):
        data = {"login" if route.split("?", 1)[0] == "/accounts/login/" else "username": (user or self.user).email,
                "password": self.password if password is None else password,
                "csrfmiddlewaretoken": client.cookies["csrftoken"].value}
        return client.post(route, data, **kwargs)

    def event(self, index=-1):
        self.assertTrue(self.capture.messages, "No canonical authentication event was emitted")
        return json.loads(self.capture.messages[index])

    def test_three_route_success_has_one_unscoped_event_and_qualified_projection(self):
        for path, user, label in (("/login/", self.user, "custom"), ("/accounts/login/", self.user, "allauth"),
                                  ("/secure-admin-panel/login/", self.staff, "admin")):
            before = len(self.capture.messages)
            client = self.browser(path)
            self.assertEqual(self.post(client, path, user).status_code, 302)
            self.assertEqual(client.session.get("_auth_user_id"), str(user.pk))
            self.assertEqual(len(self.capture.messages), before + 1, "Expected exactly one canonical event")
            event = self.event()
            self.assertEqual((event["route"], event["outcome"], event["actor_id"], event["organization_id"]),
                             (label, "authenticated", str(user.pk), None))
            self.assertEqual(uuid.UUID(event["event_id"]).version, 4)
            self.assertEqual(SecurityLog.objects.filter(metadata__event_id=event["event_id"]).count(), int(user == self.user))

    def test_unknown_and_colliding_custom_submissions_are_generic_rejections(self):
        unknown = SimpleNamespace(email="absent-" + secrets.token_hex(6) + "@example.test")
        for user in (unknown, self.user):
            if user is self.user:
                get_user_model().objects.create_user(email=self.user.email.upper(), username="collision", password=self.password)
            self.assertEqual(self.post(self.browser(), user=user).status_code, 200)
            event = self.event()
            self.assertEqual((event["outcome"], event["reason"], event["actor_id"], event["organization_id"]),
                             ("rejected", "credentials_rejected", None, None))
        self.assertEqual(len(self.capture.messages), 2)
        self.assertFalse(SecurityLog.objects.exists())

    def test_rejected_passwords_and_inactive_accounts_across_routes(self):
        inactive = get_user_model().objects.create_user(email="inactive@example.test", username="inactive", password=self.password, is_active=False)
        for route in ("/login/", "/accounts/login/", "/secure-admin-panel/login/"):
            for user, password in ((self.user, "synthetic-wrong"), (inactive, self.password)):
                before = len(self.capture.messages)
                client = self.browser(route)
                self.assertEqual(self.post(client, route, user, password).status_code, 200)
                self.assertNotIn("_auth_user_id", client.session)
                self.assertEqual(len(self.capture.messages), before + 1)
                self.assertEqual((self.event()["outcome"], self.event()["actor_id"]), ("rejected", None))
        self.assertFalse(SecurityLog.objects.exists())

    def test_valid_nonstaff_admin_is_eligibility_rejection(self):
        path = "/secure-admin-panel/login/"
        client = self.browser(path)
        self.assertEqual(self.post(client, path).status_code, 200)
        event = self.event()
        self.assertEqual((event["outcome"], event["reason"], event["actor_id"]), ("eligibility_rejected", "admin_eligibility", None))
        self.assertNotIn("_auth_user_id", client.session)
        self.assertFalse(SecurityLog.objects.exists())

    def test_tenant_projection_requires_one_fresh_active_context(self):
        variants = ("none", "one", "multiple", "inactive_member", "deleted_member", "inactive_org", "deleted_org", "superuser_none")
        for n, variant in enumerate(variants):
            user = get_user_model().objects.create_user(email="scope-%d@example.test" % n, username="scope-%d" % n,
                                                       password=self.password, is_superuser=variant == "superuser_none")
            if variant not in ("none", "superuser_none"):
                org = Organization.objects.create(name="Scope %d" % n, slug="scope-%d" % n, is_active=variant != "inactive_org")
                member = OrganizationMember.objects.create(user=user, organization=org, is_active=variant != "inactive_member")
                if variant == "deleted_member":
                    member.delete()
                if variant == "deleted_org":
                    org.delete()
                if variant == "multiple":
                    OrganizationMember.objects.create(user=user, organization=self.org)
            self.assertEqual(self.post(self.browser(), user=user).status_code, 302)
            event = self.event()
            self.assertIsNone(event["organization_id"])
            self.assertEqual(SecurityLog.objects.filter(metadata__event_id=event["event_id"]).count(), int(variant == "one"))

    def test_invalid_missing_peer_and_forwarded_values_never_fabricate_projection(self):
        for peer in ("", "invalid", None):
            client = self.browser()
            response = self.post(client, REMOTE_ADDR=peer, HTTP_X_FORWARDED_FOR="198.51.100.99")
            self.assertEqual(response.status_code, 302)
            self.assertIsNone(self.event()["peer_ip"])
            self.assertFalse(SecurityLog.objects.filter(metadata__event_id=self.event()["event_id"]).exists())
        self.assertEqual(self.post(self.browser(), REMOTE_ADDR="192.0.2.44", HTTP_X_FORWARDED_FOR="198.51.100.99").status_code, 302)
        self.assertEqual(self.event()["peer_ip"], "192.0.2.44")
        self.assertEqual(SecurityLog.objects.get(metadata__event_id=self.event()["event_id"]).src_ip, "192.0.2.44")

    def test_disabled_coordinator_preserves_legacy_custom_and_allauth_behavior(self):
        with override_settings(AUTH_AUDIT_ENABLED=False):
            for route in ("/login/", "/accounts/login/"):
                self.assertEqual(self.post(self.browser(route), route).status_code, 302)
        self.assertEqual(self.capture.messages, [])
        row = SecurityLog.objects.get(action="login_success")
        self.assertEqual(row.source_host, "siem.example.test")
        self.assertNotIn("event_id", row.metadata)

    def test_csrf_invalid_forms_and_authenticated_redirects_are_not_password_events(self):
        for route in ("/login/", "/accounts/login/", "/secure-admin-panel/login/"):
            client = self.browser(route)
            self.assertEqual(client.post(route, {"password": self.password}).status_code, 403)
            self.assertEqual(self.post(client, route, password="").status_code, 200)
        client = self.browser()
        client.force_login(self.user)
        key = client.session.session_key
        for route in ("/login/", "/accounts/login/"):
            self.assertEqual(self.post(client, route).status_code, 302)
            self.assertTrue(client.session.session_key == key)
        self.assertEqual(self.capture.messages, [])

    def test_pre_auth_allauth_restriction_is_not_bad_password(self):
        with override_settings(AUTH_AUDIT_ENABLED=False):
            for _ in range(5):
                self.post(self.browser("/accounts/login/"), "/accounts/login/", password="synthetic-wrong")
        before = len(self.capture.messages)
        self.assertEqual(self.post(self.browser("/accounts/login/"), "/accounts/login/").status_code, 200)
        self.assertEqual(len(self.capture.messages), before)

    def test_json_and_projection_omit_identifiers_headers_tokens_and_incoming_correlation(self):
        marker = "B2B_SECRET_" + secrets.token_hex(12)
        response = self.post(self.browser(), "/login/?next=" + marker + "&org=" + str(self.org.pk),
                             HTTP_USER_AGENT=marker, HTTP_REFERER=marker, HTTP_AUTHORIZATION=marker,
                             HTTP_X_REQUEST_ID=marker, HTTP_X_FORWARDED_FOR=marker)
        self.assertEqual(response.status_code, 302)
        event = self.event()
        row = SecurityLog.objects.get(metadata__event_id=event["event_id"])
        text = self.capture.messages[-1] + row.reason + row.raw_log + row.user_agent + row.path + json.dumps(row.metadata)
        self.assertFalse(any(value in text for value in (marker, self.user.email, self.password)))
        self.assertEqual(row.source_host, "siem-auth")
        self.assertEqual(row.user_agent, "")
        self.assertIsNone(event["organization_id"])
        self.assertLessEqual(len(self.capture.messages[-1].encode()), 2048)

    def test_projection_sql_error_isolated_from_session_and_outer_transaction(self):
        original = SecurityLog.objects.create
        states = []
        def fail_insert(**kwargs):
            try:
                return original(**{**kwargs, "src_ip": "synthetic-invalid-ip"})
            except Exception as exc:
                cause = exc.__cause__
                states.append(getattr(cause, "pgcode", getattr(cause, "sqlstate", None)))
                raise
        client = self.browser()
        with transaction.atomic(), patch.object(SecurityLog.objects, "create", side_effect=fail_insert):
            self.assertEqual(self.post(client).status_code, 302)
            self.assertEqual(client.session.get("_auth_user_id"), str(self.user.pk))
            self.assertFalse(connection.needs_rollback)
            self.assertTrue(get_user_model().objects.filter(pk=self.user.pk).exists())
        self.assertEqual(states, ["22P02"])
        self.assertEqual(self.event()["outcome"], "authenticated")
        self.assertFalse(SecurityLog.objects.exists())

    def test_logger_exception_never_reverses_success_or_retries(self):
        marker = "B2B_SECRET_EXCEPTION_" + secrets.token_hex(6)
        client = self.browser()
        with patch.object(self.logger, "info", side_effect=RuntimeError(marker)) as delivery, self.assertLogs("apps.core.auth_audit", level="WARNING") as logs:
            self.assertEqual(self.post(client).status_code, 302)
        self.assertEqual(delivery.call_count, 1)
        self.assertEqual(client.session.get("_auth_user_id"), str(self.user.pk))
        self.assertFalse(any(value in "\n".join(logs.output) for value in (marker, self.user.email, self.password)))
        self.assertEqual(SecurityLog.objects.count(), 1)

    def test_exception_after_login_handled_as_200_is_one_error_not_projection(self):
        from apps.core.test_auth_throttle_integration import _AfterLoginFailure, _HandledLoginFailureMiddleware
        middleware = list(settings.MIDDLEWARE)
        middleware.insert(middleware.index("apps.core.auth_throttle_guard.SharedAuthenticationThrottleMiddleware"),
                          "apps.core.test_auth_throttle_integration._HandledLoginFailureMiddleware")
        with override_settings(MIDDLEWARE=middleware):
            client = self.browser()
            with patch("apps.core.views.redirect", side_effect=_AfterLoginFailure("Controlled post-login failure")):
                self.assertEqual(self.post(client).status_code, 200)
        event = self.event()
        self.assertEqual((event["category"], event["outcome"], event["authentication_observed"]), ("authn.error", "error", True))
        self.assertEqual(client.session.get("_auth_user_id"), str(self.user.pk))
        self.assertFalse(SecurityLog.objects.exists())
        self.assertEqual(len(self.capture.messages), 1)

    def test_5xx_after_login_retains_identity_fact_without_success_projection(self):
        from apps.core import views
        original = views.redirect
        def failure(*args, **kwargs):
            response = original(*args, **kwargs)
            response.status_code = 500
            return response
        client = self.browser()
        with patch("apps.core.views.redirect", side_effect=failure):
            response = self.post(client)
        self.assertEqual(response.status_code, 500)
        self.assertTrue(response.wsgi_request.user.is_authenticated)
        self.assertEqual((self.event()["outcome"], self.event()["actor_id"]), ("error", str(self.user.pk)))
        self.assertFalse(SecurityLog.objects.exists())

    def test_session_save_failure_is_observed_after_throttle_response(self):
        from django.contrib.sessions.backends.db import SessionStore
        from django.contrib.sessions.models import Session
        original = SessionStore.save
        def deleted_session(session, *args, **kwargs):
            if session.get("_auth_user_id"):
                Session.objects.filter(session_key=session.session_key).delete()
            return original(session, *args, **kwargs)
        client = self.browser()
        with patch.object(SessionStore, "save", new=deleted_session):
            response = self.post(client)
        self.assertEqual(response.status_code, 400)
        event = self.event()
        self.assertEqual((event["outcome"], event["authentication_observed"], event["actor_id"]), ("error", True, str(self.user.pk)))
        self.assertFalse(SecurityLog.objects.exists())

    def test_duplicate_signals_and_repeated_finalization_emit_once(self):
        from apps.core import views
        from django.contrib.auth.signals import user_logged_in
        from allauth.account.signals import user_logged_in as allauth_login
        original = views.login
        def repeated(request, user):
            original(request, user)
            user_logged_in.send(sender=type(user), request=request, user=user)
            allauth_login.send(sender=type(user), request=request, user=user)
        client = self.browser()
        with patch("apps.core.views.login", side_effect=repeated):
            response = self.post(client)
        event = self.event()
        self.assertEqual(len(self.capture.messages), 1)
        self.assertEqual(SecurityLog.objects.filter(metadata__event_id=event["event_id"]).count(), 1)
        from apps.core.auth_audit import AuthenticationAuditMiddleware
        AuthenticationAuditMiddleware(lambda request: response).process_response(response.wsgi_request, response)
        self.assertEqual(len(self.capture.messages), 1)

    def test_configured_handler_emits_json_under_debug_false_and_sanitizes_write_errors(self):
        from apps.core.auth_audit import AuthenticationAuditHandler
        handlers = [h for h in self.logger.handlers if isinstance(h, AuthenticationAuditHandler)]
        self.assertEqual(len(handlers), 1)
        self.assertFalse(settings.DEBUG)
        self.assertFalse(self.logger.propagate)
        stream = io.StringIO()
        with patch.object(handlers[0], "stream", stream):
            self.assertEqual(self.post(self.browser()).status_code, 302)
        lines = stream.getvalue().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0])["outcome"], "authenticated")
        class BrokenStream:
            def write(self, value):
                raise OSError("B2B_SECRET_STREAM_FAILURE")
            def flush(self):
                pass
        with patch.object(handlers[0], "stream", BrokenStream()), self.assertLogs("apps.core.auth_audit", level="WARNING") as warnings:
            self.assertEqual(self.post(self.browser()).status_code, 302)
        self.assertFalse(any("B2B_SECRET" in text for text in warnings.output))

    def test_attribution_lookup_failure_cannot_poison_transaction_or_hide_canonical(self):
        original = OrganizationMember.objects.filter
        def invalid_read(*args, **kwargs):
            # Force a real PostgreSQL cast error inside the projection savepoint.
            with connection.cursor() as cursor:
                cursor.execute("SELECT CAST(%s AS inet)", ["synthetic-invalid-ip"])
            return original(*args, **kwargs)
        with transaction.atomic(), patch.object(OrganizationMember.objects, "filter", side_effect=invalid_read):
            client = self.browser()
            self.assertEqual(self.post(client).status_code, 302)
            self.assertFalse(connection.needs_rollback)
            self.assertEqual(client.session.get("_auth_user_id"), str(self.user.pk))
        self.assertEqual(self.event()["outcome"], "authenticated")
        self.assertFalse(SecurityLog.objects.exists())

    def test_prior_admin_session_does_not_supply_rejected_actor(self):
        client = self.browser("/secure-admin-panel/login/")
        client.force_login(self.staff)
        self.assertEqual(self.post(client, "/secure-admin-panel/login/", password="synthetic-wrong").status_code, 200)
        self.assertEqual(client.session.get("_auth_user_id"), str(self.staff.pk))
        self.assertIsNone(self.event()["actor_id"])
        self.assertEqual(self.event()["outcome"], "rejected")

    def test_signal_receiver_error_before_audit_observation_does_not_infer_actor(self):
        User = get_user_model()
        original = User.save
        def failed_last_login(user, *args, **kwargs):
            if kwargs.get("update_fields") == ["last_login"]:
                raise RuntimeError("B2B_SECRET_LAST_LOGIN_FAILURE")
            return original(user, *args, **kwargs)
        client = self.browser()
        client.raise_request_exception = False
        with patch.object(User, "save", new=failed_last_login):
            self.assertEqual(self.post(client).status_code, 500)
        event = self.event()
        self.assertEqual((event["outcome"], event["authentication_observed"], event["actor_id"]), ("error", False, None))
        self.assertFalse(SecurityLog.objects.exists())

    def test_signup_and_confirmation_routes_remain_outside_password_audit(self):
        from allauth.account.models import EmailAddress, EmailConfirmationHMAC
        client = self.browser("/accounts/signup/")
        response = client.post("/accounts/signup/", {"email": "signup-" + secrets.token_hex(6) + "@example.test",
            "password1": self.password, "password2": self.password, "csrfmiddlewaretoken": client.cookies["csrftoken"].value})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.capture.messages, [])
        address = EmailAddress.objects.create(user=self.staff, email=self.staff.email, primary=True, verified=False)
        target = "/accounts/confirm-email/" + EmailConfirmationHMAC(address).key + "/"
        client = self.browser()
        self.assertEqual(self.post(client).status_code, 302)
        count = len(self.capture.messages)
        key = client.session.session_key
        for method in (client.get, client.head):
            self.assertEqual(method(target).status_code, 200)
            self.assertTrue(client.session.session_key == key)
            self.assertEqual(client.session.get("_auth_user_id"), str(self.user.pk))
        address.refresh_from_db()
        self.assertFalse(address.verified)
        self.assertEqual(len(self.capture.messages), count)

    def test_foreign_selectors_and_readonly_permissions_do_not_change_projection(self):
        foreign = Organization.objects.create(name="Foreign tenant", slug="audit-foreign")
        SecurityLog.objects.create(organization=foreign, source_type="nginx", source_host="foreign", timestamp=timezone.now(),
                                   src_ip="192.0.2.99", action="deny", severity="high", raw_log="B2B_FOREIGN_RECORD", reason="B2B_FOREIGN_RECORD")
        client = self.browser()
        self.assertEqual(self.post(client, "/login/?org=" + str(foreign.pk)).status_code, 302)
        projection = SecurityLog.objects.get(metadata__event_id=self.event()["event_id"])
        self.assertEqual(projection.organization_id, self.org.pk)
        response = client.post("/org/settings/keys/", {"action": "create", "csrfmiddlewaretoken": client.cookies["csrftoken"].value})
        self.assertEqual(response.status_code, 403)
        response = client.get("/logs/")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b"B2B_FOREIGN_RECORD", response.content)
        self.assertEqual(client.get("/logs/?org=" + str(foreign.pk)).status_code, 403)

    def test_membership_revocation_before_projection_is_freshly_observed(self):
        def revoke(record):
            if record.name == "siem.auth_audit":
                OrganizationMember.objects.filter(pk=self.membership.pk).update(is_active=False)
            return True
        self.capture.addFilter(revoke)
        self.assertEqual(self.post(self.browser()).status_code, 302)
        self.assertEqual(self.event()["outcome"], "authenticated")
        self.assertFalse(SecurityLog.objects.exists())

    def test_natural_key_collision_policies_are_not_replaced_by_audit(self):
        other = get_user_model().objects.create_user(email=self.user.email.upper(), username="upper", password="Synthetic-other-password-23!")
        self.assertEqual(self.post(self.browser()).status_code, 200)
        self.assertEqual(self.event()["outcome"], "rejected")
        self.assertEqual(self.post(self.browser("/accounts/login/"), "/accounts/login/", user=other).status_code, 302)
        self.assertEqual(self.event()["actor_id"], str(self.user.pk))
        other.is_staff = True
        other.save(update_fields=["is_staff"])
        self.assertEqual(self.post(self.browser("/secure-admin-panel/login/"), "/secure-admin-panel/login/", other, "Synthetic-other-password-23!").status_code, 302)
        self.assertEqual(self.event()["actor_id"], str(other.pk))

    def test_verified_zero_primary_key_is_not_treated_as_unverified(self):
        user = get_user_model().objects.create_user(pk=0, email="zero@example.test", username="zero", password=self.password)
        OrganizationMember.objects.create(user=user, organization=self.org)
        self.assertEqual(self.post(self.browser(), user=user).status_code, 302)
        self.assertEqual(self.event()["actor_id"], "0")
        self.assertEqual(SecurityLog.objects.filter(metadata__event_id=self.event()["event_id"]).count(), 1)

    def test_canonical_and_warning_write_failure_never_prints_chained_exceptions(self):
        from contextlib import ExitStack
        class RecoveringStream:
            def __init__(self):
                self.writes = 0
                self.output = []
            def write(self, value):
                self.writes += 1
                if self.writes <= 2:
                    raise OSError("B2B_SECRET_CHAINED_EXCEPTION")
                self.output.append(value)
            def flush(self):
                pass
        stream = RecoveringStream()
        warning_logger = logging.getLogger("apps.core.auth_audit")
        with ExitStack() as stack:
            stack.enter_context(patch("sys.stderr", stream))
            for handler in [*self.logger.handlers, *warning_logger.handlers]:
                if isinstance(handler, logging.StreamHandler):
                    stack.enter_context(patch.object(handler, "stream", stream))
            client = self.browser()
            self.assertEqual(self.post(client).status_code, 302)
        self.assertGreaterEqual(stream.writes, 2)
        self.assertFalse(any("B2B_SECRET" in value for value in stream.output))
        self.assertEqual(client.session.get("_auth_user_id"), str(self.user.pk))


@unittest.skipUnless(os.environ.get("SIEM_THROTTLE_TEST_OPERATOR_URL"), "requires approved disposable PostgreSQL lab")
class AuditCommitBoundaryTests(unittest.TestCase):
    @override_settings(AUTH_AUDIT_ENABLED=True, AUTH_THROTTLE_ENABLED=False, ALLOWED_HOSTS=["siem.example.test"], ENABLE_GEO_LOOKUP=False)
    def test_committed_projection_with_lost_ack_is_never_retried(self):
        from django.db import connections, OperationalError
        self.assertFalse(connection.in_atomic_block)
        password = secrets.token_urlsafe(24)
        user = get_user_model().objects.create_user(email="commit-" + secrets.token_hex(6) + "@example.test", username="commit", password=password)
        org = Organization.objects.create(name="Commit boundary", slug="commit-" + secrets.token_hex(6))
        OrganizationMember.objects.create(user=user, organization=org)
        self.addCleanup(lambda: get_user_model().objects.filter(pk=user.pk).delete())
        self.addCleanup(lambda: Organization.objects.filter(pk=org.pk).delete())
        alias = "audit_ack_control"
        connections.databases[alias] = dict(connection.settings_dict)
        other = connections[alias]
        def close():
            other.close()
            del connections[alias]
            del connections.databases[alias]
        self.addCleanup(close)
        with other.cursor() as cursor:
            cursor.execute("SELECT current_user")
            self.assertEqual(cursor.fetchone()[0], "siem_app_runtime")
        self.assertTrue(other.get_autocommit())
        capture = _Capture()
        logger = logging.getLogger("siem.auth_audit")
        logger.addHandler(capture)
        self.addCleanup(logger.removeHandler, capture)
        calls = []
        def committed_but_unacknowledged(**values):
            # This second restricted connection really commits the INSERT.
            row = SecurityLog.objects.using(alias).create(**values)
            calls.append(row.pk)
            raise OperationalError("B2B_SECRET_ACK_LOST")
        client = Client(enforce_csrf_checks=True, HTTP_HOST="siem.example.test")
        client.get("/login/")
        with patch.object(SecurityLog.objects, "create", side_effect=committed_but_unacknowledged), self.assertLogs("apps.core.auth_audit", level="WARNING") as warnings:
            response = client.post("/login/", {"username": user.email, "password": password,
                                  "csrfmiddlewaretoken": client.cookies["csrftoken"].value})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(client.session.get("_auth_user_id"), str(user.pk))
        self.assertEqual(len(capture.messages), 1)
        event = json.loads(capture.messages[0])
        self.assertEqual(len(calls), 1)
        self.assertEqual(SecurityLog.objects.filter(metadata__event_id=event["event_id"]).count(), 1)
        self.assertFalse(any("B2B_SECRET" in line for line in warnings.output))

"""Opt-in authentication integration against task-owned PostgreSQL and Redis."""

import importlib
import json
import os
import secrets
import socket
import socketserver
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlencode

import redis
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.contrib.auth.signals import user_logged_in
from django.db import connection, transaction
from django.http import HttpResponse
from django.test import Client, RequestFactory, TestCase, override_settings
from django.urls import resolve
from django.utils.deprecation import MiddlewareMixin

from apps.core.auth_throttle import ThrottleStore
from apps.logs.models import SecurityLog
from apps.organizations.models import Organization, OrganizationMember


class _AfterLoginFailure(Exception):
    pass


class _HandledLoginFailureMiddleware(MiddlewareMixin):
    def process_exception(self, request, exception):
        if isinstance(exception, _AfterLoginFailure):
            return HttpResponse("Controlled handled login failure.")


@contextmanager
def _redirect_diagnostic(test, route, iteration, destination_class):
    """T1D-only observers delegate every decision; never retain request inputs."""
    trace = {"kind": "redirect", "route": "custom" if route == "/login/" else "allauth",
             "iteration": iteration, "destination_class": destination_class,
             "audit_enabled": settings.AUTH_AUDIT_ENABLED is True,
             "storage_enabled": settings.AUTH_AUDIT_STORAGE_ENABLED is True,
             "throttle_enabled": settings.AUTH_THROTTLE_ENABLED is True,
             "denials": [], "operations": [], "redis_calls": [], "redirect_checks": []}
    if os.environ.get("SIEM_T1D_DIAGNOSTICS") != "1":
        yield trace
        return
    from apps.core import views, auth_redirects
    from redis.retry import Retry
    from redis.backoff import NoBackoff
    prefix = os.environ.get("SIEM_T1P_PREFIX") == "1"
    reader = None
    if not prefix:
        reader = redis.Redis.from_url(os.environ["SIEM_THROTTLE_TEST_OPERATOR_URL"], socket_timeout=.1,
                                     socket_connect_timeout=.1, retry=Retry(NoBackoff(), 0), retry_on_timeout=False)
    trace["network_observation_mode"] = "post_failure_only" if prefix else "bracketed_snapshots"
    last_peer = None
    store, guard = test.store, test.guard
    deny, execute, evaluate, admit = guard._deny, store._execute, store._redis.eval, store.admit
    get_store = guard.get_worker_store
    view_redirect, account_redirect = views.is_safe_auth_redirect, auth_redirects.is_safe_auth_redirect

    def error(exc):
        for name, label in (("OutOfMemoryError", "out_of_memory"), ("NoPermissionError", "permission"),
                            ("AuthenticationError", "authentication"), ("BusyLoadingError", "loading")):
            kind = getattr(redis.exceptions, name, None)
            if kind is not None and isinstance(exc, kind):return label
        for kind, label in ((redis.exceptions.TimeoutError, "timeout"),
                            (redis.exceptions.ConnectionError, "connection"),
                            (redis.exceptions.ResponseError, "redis_response")):
            if isinstance(exc, kind):return label
        return "other"

    def snapshot(peer, post_response=False):
        if prefix and not post_response:
            return {"observed": False, "omitted": "prefix_no_extra_network"}
        try:
            pipe = reader.pipeline(transaction=False)
            pipe.time(); pipe.getrange(store.ready_key, 0, 64); pipe.pttl(store.ready_key)
            pipe.getrange(store.registry_key, 0, 524288); pipe.pttl(store.registry_key)
            pipe.getrange(store.peer_key(peer), 0, 65536)
            stamp, ready, ready_ttl, registry_raw, registry_ttl, peer_raw = pipe.execute()
            now = stamp[0]*1000+stamp[1]//1000
            registry = json.loads(registry_raw) if registry_raw and len(registry_raw) <= 524288 else None
            state = json.loads(peer_raw) if peer_raw and len(peer_raw) <= 65536 else None
            peers = registry.get("peers", {}) if isinstance(registry, dict) else {}
            return {"observed": True, "redis_time_ms": now, "ready_matches": ready == store.fingerprint.encode(),
                    "ready_ttl_positive": ready_ttl > 0, "registry_ttl_positive": registry_ttl > 0,
                    "registry_valid_object": isinstance(registry, dict),
                    "registry_fingerprint_matches": isinstance(registry, dict) and registry.get("fingerprint") == store.fingerprint,
                    "registry_has_peer": peer in peers,
                    "registry_expiry_ahead_of_policy": any(type(v) is int and v > now+store.policy.lifetime_ms for v in peers.values()),
                    "peer_present": bool(peer_raw), "peer_valid_object": isinstance(state, dict),
                    "peer_time_ms": state.get("time") if isinstance(state, dict) else None,
                    "peer_time_ahead": isinstance(state, dict) and type(state.get("time")) is int and state["time"] > now,
                    "slots_free": store._operations._value, "store_closed": store._closed.is_set()}
        except Exception as exc:
            return {"observed": False, "observation_error": error(exc)}

    def denied(route, status, category, *args, **kwargs):
        answer = deny(route, status, category, *args, **kwargs)
        trace["denials"].append({"producer": "shared_guard", "status": status, "category": category})
        return answer

    def worker_store():
        answer = get_store()
        trace["store_is_fixture"] = answer is store
        trace["store_present"] = answer is not None
        return answer

    def operation(script, peer, account, token, mode):
        nonlocal last_peer
        last_peer = peer
        row = {"operation": "settlement" if mode in ("success", "failure", "neutral") else "admission",
               "before": snapshot(peer)}
        trace["operations"].append(row)
        started = time.monotonic()
        answer = execute(script, peer, account, token, mode)
        row.update(elapsed_ms=round((time.monotonic()-started)*1000, 3),
                   reply_code=answer[0] if isinstance(answer, list) and answer and answer[0] in (0, 1, 2) else None,
                   after=snapshot(peer))
        return answer

    def admission(*args, **kwargs):
        trace["admission_attempted"] = True
        answer = admit(*args, **kwargs)
        trace["admission_status"] = answer.status if answer.status in ("admitted", "limited", "unavailable") else "invalid"
        return answer

    def redis_eval(*args, **kwargs):
        row = {"started": True}
        trace["redis_calls"].append(row)
        try:
            answer = evaluate(*args, **kwargs)
            row["reply_code"] = answer[0] if isinstance(answer, list) and answer and answer[0] in (0, 1, 2) else None
            return answer
        except Exception as exc:
            row["error_category"] = error(exc)
            raise

    def checked(original, request, destination):
        answer = original(request, destination)
        trace["redirect_checks"].append({"reached": True, "allowed": bool(answer)})
        return answer

    try:
        with ExitStack() as stack:
            stack.enter_context(patch.object(guard, "_deny", side_effect=denied))
            stack.enter_context(patch.object(guard, "get_worker_store", side_effect=worker_store))
            stack.enter_context(patch.object(store, "_execute", side_effect=operation))
            stack.enter_context(patch.object(store, "admit", side_effect=admission))
            stack.enter_context(patch.object(store._redis, "eval", side_effect=redis_eval))
            stack.enter_context(patch.object(views, "is_safe_auth_redirect", side_effect=lambda *a: checked(view_redirect, *a)))
            stack.enter_context(patch.object(auth_redirects, "is_safe_auth_redirect", side_effect=lambda *a: checked(account_redirect, *a)))
            yield trace
    finally:
        if prefix and last_peer is not None and any(row["status"] == 503 and row["category"] == "dependency" for row in trace["denials"]):
            # The response has completed; never insert observer RTTs into admission.
            reader = redis.Redis.from_url(os.environ["SIEM_THROTTLE_TEST_OPERATOR_URL"], socket_timeout=.1,
                                         socket_connect_timeout=.1, retry=Retry(NoBackoff(), 0), retry_on_timeout=False)
            trace["post_response_dependency_state"] = snapshot(last_peer, post_response=True)
        if reader is not None:
            reader.close()
        print("B2CB_DIAGNOSTIC "+json.dumps(trace), flush=True)


@unittest.skipUnless(os.environ.get("SIEM_THROTTLE_TEST_OPERATOR_URL"), "requires isolated Redis/PostgreSQL authentication lab")
@override_settings(ALLOWED_HOSTS=["siem.example.test"], ENABLE_GEO_LOOKUP=False,
                   EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
class SharedAuthenticationThrottleTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.password = secrets.token_urlsafe(24)
        cls.member = get_user_model().objects.create_user(
            email="member-" + secrets.token_hex(5) + "@example.test", username="member", password=cls.password,
        )
        cls.staff = get_user_model().objects.create_user(
            email="staff-" + secrets.token_hex(5) + "@example.test", username="staff", password=cls.password, is_staff=True,
        )
        cls.org = Organization.objects.create(name="Synthetic throttle tenant", slug="throttle-tenant")
        OrganizationMember.objects.create(user=cls.member, organization=cls.org, role="readonly")

    def setUp(self):
        try:
            self.guard = importlib.import_module("apps.core.auth_throttle_guard")
        except ModuleNotFoundError:
            self.fail("Shared authentication integration has not been implemented")
        cache.clear()
        self.namespace = "i" + secrets.token_hex(6)
        self.key = secrets.token_bytes(32)
        self.operator = redis.Redis.from_url(os.environ["SIEM_THROTTLE_TEST_OPERATOR_URL"])
        self.enabled = override_settings(
            AUTH_THROTTLE_ENABLED=True,
            AUTH_THROTTLE_REDIS_URL=os.environ["SIEM_THROTTLE_TEST_APPLICATION_URL"],
            AUTH_THROTTLE_HMAC_KEY=self.key.hex(), AUTH_THROTTLE_NAMESPACE=self.namespace,
        )
        self.enabled.enable()
        self.addCleanup(self.enabled.disable)
        self.store = self.guard.get_worker_store()
        self.assertIsNotNone(self.store)
        self.operator.set(self.store.ready_key, self.store.fingerprint, px=1_800_000)
        self.operator.set(self.store.registry_key, json.dumps({"fingerprint": self.store.fingerprint, "peers": {}}), px=1_800_000)
        self.addCleanup(self.cleanup)

    def cleanup(self):
        keys = list(self.operator.scan_iter(match=self.store.prefix + "*"))
        if keys:
            self.operator.delete(*keys)
        self.operator.close()

    def browser(self, route="/login/", **extra):
        client = Client(enforce_csrf_checks=True, HTTP_HOST="siem.example.test")
        response = client.get(route, **extra)
        self.assertEqual(response.status_code, 200)
        return client

    def post(self, client, route, user=None, password=None, **extra):
        user = user or self.member
        path = route.split("?", 1)[0]
        data = {"login" if path == "/accounts/login/" else "username": user.email,
                "password": self.password if password is None else password,
                "csrfmiddlewaretoken": client.cookies["csrftoken"].value}
        if path == "/secure-admin-panel/login/":
            data["next"] = "/secure-admin-panel/"
        return client.post(route, data, **extra)

    def test_resolved_routes_and_shared_account_quota(self):
        routes = ("/login/", "/accounts/login/", "/secure-admin-panel/login/")
        self.assertEqual([resolve(p).view_name for p in routes], ["login", "account_login", "admin:login"])
        for n in range(5):
            route = routes[n % 3]
            response = self.post(self.browser(route), route, password="synthetic-wrong")
            self.assertEqual(response.status_code, 200)
        for route in routes:
            response = self.post(self.browser(route), route, password="synthetic-wrong")
            self.assertEqual(response.status_code, 429)
            self.assertEqual(response["Cache-Control"], "no-store")

    def test_success_creates_session_and_one_existing_custom_audit(self):
        client = self.browser()
        original_csrf = client.cookies["csrftoken"].value
        response = self.post(client, "/login/")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(client.session.get("_auth_user_id"), str(self.member.pk))
        self.assertTrue(client.cookies["csrftoken"].value != original_csrf)
        self.assertEqual(SecurityLog.objects.filter(action="login_success", organization=self.org).count(), 1)
        peer, _ = self.store.identity("127.0.0.1", self.member.email)
        self.assertEqual(json.loads(self.operator.get(self.store.peer_key(peer)))["pairs"], {})

    def state(self, peer="127.0.0.1", account=None):
        source, _ = self.store.identity(peer, account or self.member.email)
        return json.loads(self.operator.get(self.store.peer_key(source)))

    def test_nonstaff_valid_admin_password_consumes_failed_pair_slot(self):
        route = "/secure-admin-panel/login/"
        client = self.browser(route)
        response = self.post(client, route)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("_auth_user_id", client.session)
        state = self.state()
        self.assertEqual(len(state["pairs"]), 1)
        self.assertEqual(next(iter(state["pairs"].values()))[0]["status"], "f")
        self.member.refresh_from_db()
        self.assertFalse(self.member.is_staff)

    def test_unknown_custom_account_dummy_verification_is_a_failed_slot(self):
        user = SimpleNamespace(email="absent-" + secrets.token_hex(5) + "@example.test")
        response = self.post(self.browser(), "/login/", user=user, password="synthetic-wrong")
        self.assertEqual(response.status_code, 200)
        state = self.state(account=user.email)
        self.assertEqual(len(state["pairs"]), 1)
        self.assertEqual(next(iter(state["pairs"].values()))[0]["status"], "f")

    def test_allauth_post_verification_rejection_retains_failed_slot(self):
        route = "/accounts/login/"
        with patch("allauth.account.internal.flows.login.is_login_rate_limited", return_value=True):
            client = self.browser(route)
            response = self.post(client, route)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("_auth_user_id", client.session)
        state = self.state()
        self.assertEqual(len(state["pairs"]), 1)
        self.assertEqual(next(iter(state["pairs"].values()))[0]["status"], "f")

    def test_actual_username_field_normalization_does_not_split_quota(self):
        route = "/login/"
        wide = "".join(chr(ord(char) + 0xFEE0) if "a" <= char <= "z" else char for char in self.member.email)
        for email in (self.member.email, wide):
            response = self.post(self.browser(), route, user=SimpleNamespace(email=email), password="synthetic-wrong")
            self.assertEqual(response.status_code, 200)
        self.assertEqual(len(self.state()["pairs"]), 1)
        self.assertEqual(len(next(iter(self.state()["pairs"].values()))), 2)

    def test_all_three_handlers_accept_and_reject_credentials(self):
        for route, user in (("/login/", self.member), ("/accounts/login/", self.member), ("/secure-admin-panel/login/", self.staff)):
            with self.subTest(route=route):
                client = self.browser(route)
                self.assertEqual(self.post(client, route, user=user, password="synthetic-wrong").status_code, 200)
                self.assertNotIn("_auth_user_id", client.session)
                self.assertEqual(self.post(client, route, user=user).status_code, 302)
                self.assertEqual(client.session.get("_auth_user_id"), str(user.pk))

    def test_source_and_admin_budgets_charge_preverification_rejections(self):
        clients = {route: self.browser(route) for route in ("/login/", "/accounts/login/", "/secure-admin-panel/login/")}
        for n in range(30):
            route = "/secure-admin-panel/login/" if n % 6 == 0 else ("/login/" if n % 2 else "/accounts/login/")
            client = clients[route]
            data = {"login" if route == "/accounts/login/" else "username": self.member.email,
                    "csrfmiddlewaretoken": client.cookies["csrftoken"].value}
            self.assertEqual(client.post(route, data).status_code, 200)
        self.assertEqual(self.state()["pairs"], {})
        response = self.post(clients["/login/"], "/login/", password="synthetic-wrong")
        self.assertEqual(response.status_code, 429)

    def test_admin_budget_is_additional_not_account_quota(self):
        route = "/secure-admin-panel/login/"
        client = self.browser(route)
        for _ in range(5):
            response = client.post(route, {"username": self.member.email, "csrfmiddlewaretoken": client.cookies["csrftoken"].value})
            self.assertEqual(response.status_code, 200)
        self.assertEqual(self.state()["pairs"], {})
        self.assertEqual(self.post(client, route, password="synthetic-wrong").status_code, 429)
        self.assertEqual(self.post(self.browser(), "/login/", password="synthetic-wrong").status_code, 200)

    def test_csrf_rejection_precedes_unavailable_store_without_charge(self):
        self.operator.delete(self.store.ready_key)
        for route in ("/login/", "/accounts/login/", "/secure-admin-panel/login/"):
            client = Client(enforce_csrf_checks=True, HTTP_HOST="siem.example.test")
            response = client.post(route, {"username": self.member.email, "password": self.password})
            self.assertEqual(response.status_code, 403)
        self.assertEqual(list(self.operator.scan_iter(match=self.store.prefix + "peer:*")), [])

    def test_get_head_and_unrelated_posts_do_not_charge(self):
        for route in ("/login/", "/accounts/login/", "/secure-admin-panel/login/"):
            client = self.browser(route)
            self.assertEqual(client.head(route).status_code, 200)
            response = client.post("/health/", {"csrfmiddlewaretoken": client.cookies["csrftoken"].value})
            self.assertEqual(response.status_code, 200)
        self.assertEqual(list(self.operator.scan_iter(match=self.store.prefix + "peer:*")), [])

    def test_authenticated_redirects_preserve_session_with_redis_unavailable(self):
        client = self.browser()
        client.force_login(self.member)
        original = client.session.session_key
        self.operator.delete(self.store.ready_key)
        for route in ("/login/", "/accounts/login/"):
            self.assertEqual(self.post(client, route, password="synthetic-wrong").status_code, 302)
            self.assertTrue(client.session.session_key == original)
            self.assertEqual(client.session.get("_auth_user_id"), str(self.member.pk))
        self.assertEqual(self.post(client, "/secure-admin-panel/login/", password="synthetic-wrong").status_code, 503)
        self.assertTrue(client.session.session_key == original)
        self.assertEqual(list(self.operator.scan_iter(match=self.store.prefix + "peer:*")), [])

    def test_invalid_missing_peer_and_spoofed_headers(self):
        for peer in ("", "invalid", "fe80::1%unapproved"):
            client = self.browser()
            with patch.object(get_user_model(), "check_password", side_effect=AssertionError("must not verify")):
                self.assertEqual(self.post(client, "/login/", REMOTE_ADDR=peer).status_code, 503)
        class Peerless(Client):
            def _base_environ(self, **request):
                env = super()._base_environ(**request)
                env.pop("REMOTE_ADDR", None)
                return env
        client = Peerless(enforce_csrf_checks=True, HTTP_HOST="siem.example.test")
        client.get("/login/")
        self.assertEqual(self.post(client, "/login/").status_code, 503)
        for supplied in ("198.51.100.1", "198.51.100.1,198.51.100.2", "malformed"):
            client = self.browser()
            self.assertEqual(self.post(client, "/login/", password="synthetic-wrong", REMOTE_ADDR="192.0.2.77",
                HTTP_X_FORWARDED_FOR=supplied, HTTP_X_REAL_IP=supplied, HTTP_FORWARDED=supplied).status_code, 200)
        keys = list(self.operator.scan_iter(match=self.store.prefix + "peer:*"))
        self.assertEqual(len(keys), 1)
        self.assertEqual(keys[0].decode(), self.store.peer_key(self.store.identity("192.0.2.77", self.member.email)[0]))

    def test_enabled_bad_configuration_fails_closed_and_disabled_is_unchanged(self):
        configurations = ({"AUTH_THROTTLE_HMAC_KEY": ""}, {"AUTH_THROTTLE_REDIS_URL": ""},
                          {"AUTH_THROTTLE_NAMESPACE": "invalid namespace"}, {"AUTH_THROTTLE_ENABLED": None})
        for configuration in configurations:
            with override_settings(**configuration):
                client = self.browser()
                with patch.object(get_user_model(), "check_password", side_effect=AssertionError("must not verify")):
                    self.assertEqual(self.post(client, "/login/").status_code, 503)
        with override_settings(AUTH_THROTTLE_ENABLED=False, AUTH_THROTTLE_REDIS_URL=""):
            client = self.browser()
            self.assertEqual(self.post(client, "/login/").status_code, 302)

    def test_missing_control_state_and_timeout_deny_before_credentials(self):
        for key in (self.store.ready_key, self.store.registry_key):
            saved = self.operator.get(key)
            self.operator.delete(key)
            client = self.browser()
            with patch.object(get_user_model(), "check_password", side_effect=AssertionError("must not verify")):
                response = self.post(client, "/login/")
            self.assertEqual(response.status_code, 503)
            self.assertEqual(response["Retry-After"], "30")
            self.operator.set(key, saved, px=1_800_000)
        client = self.browser()
        self.operator.execute_command("CLIENT", "PAUSE", 750, "ALL")
        start = time.monotonic()
        with patch.object(get_user_model(), "check_password", side_effect=AssertionError("must not verify")):
            self.assertEqual(self.post(client, "/login/").status_code, 503)
        self.assertLess(time.monotonic() - start, 0.5)
        time.sleep(0.8)  # Let the intentionally paused task Redis recover.

    def test_raw_input_guard_and_case_normalization(self):
        client = self.browser()
        with patch.object(get_user_model(), "check_password", side_effect=AssertionError("must not verify")):
            response = self.post(client, "/login/", user=SimpleNamespace(email=" " * 4097 + self.member.email))
        self.assertEqual(response.status_code, 503)
        for spelling in (self.member.email, self.member.email.upper(), "  " + self.member.email + "  "):
            self.assertEqual(self.post(self.browser(), "/login/", user=SimpleNamespace(email=spelling), password="synthetic-wrong").status_code, 200)
        self.assertEqual(len(self.state()["pairs"]), 1)
        self.assertEqual(len(next(iter(self.state()["pairs"].values()))), 3)

    def test_allauth_existing_preverification_limit_is_neutral(self):
        route = "/accounts/login/"
        with override_settings(AUTH_THROTTLE_ENABLED=False):
            for _ in range(5):
                self.assertEqual(self.post(self.browser(route), route, password="synthetic-wrong").status_code, 200)
        client = self.browser(route)
        with patch.object(get_user_model(), "check_password", side_effect=AssertionError("allauth must reject before password")):
            response = self.post(client, route)
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.wsgi_request._shared_auth_attempt.verified)
        self.assertEqual(self.state()["pairs"], {})

    def test_settlement_failure_preserves_success_session_and_audit(self):
        def refuse(sender, request, **kwargs):
            self.operator.execute_command("ACL", "SETUSER", "guard", "resetkeys", "%R~siem:auth:*:ready", "%RW~siem:auth:*:registry", "%R~siem:auth:*:peer:*")
        client = self.browser()
        user_logged_in.connect(refuse, dispatch_uid="b1b2.test.settlement", weak=False)
        try:
            with self.assertLogs("apps.core.auth_throttle_guard", level="WARNING") as records:
                response = self.post(client, "/login/")
        finally:
            user_logged_in.disconnect(dispatch_uid="b1b2.test.settlement")
            self.operator.execute_command("ACL", "SETUSER", "guard", "resetkeys", "%R~siem:auth:*:ready", "%RW~siem:auth:*:registry", "%RW~siem:auth:*:peer:*")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(client.session.get("_auth_user_id"), str(self.member.pk))
        self.assertEqual(SecurityLog.objects.filter(action="login_success").count(), 1)
        self.assertEqual(next(iter(self.state()["pairs"].values()))[0]["status"], "p")
        text = "\n".join(records.output)
        self.assertIn("category=settlement", text)
        self.assertFalse(any(value in text for value in (self.password, self.member.email, self.key.hex(), self.store.fingerprint)))

    def test_unexpected_view_exception_keeps_pending_reservation(self):
        client = self.browser()
        client.raise_request_exception = False
        with patch("apps.core.views.EmailAuthenticationForm", side_effect=RuntimeError("controlled synthetic failure")):
            self.assertEqual(self.post(client, "/login/").status_code, 500)
        self.assertEqual(next(iter(self.state()["pairs"].values()))[0]["status"], "p")
        self.assertNotIn("_auth_user_id", client.session)

    def assert_rejection_settlement(self, status, password, expected_statuses):
        client = self.browser()
        # Change only the response after the real form and password path ran.
        with patch("apps.core.views.render", return_value=HttpResponse(status=status)):
            response = self.post(client, "/login/", password=password)
        self.assertEqual(response.status_code, status)
        attempt = response.wsgi_request._shared_auth_attempt
        self.assertEqual(attempt.verified, bool(password))
        self.assertFalse(attempt.succeeded)
        reservations = [item["status"] for items in self.state()["pairs"].values() for item in items]
        self.assertEqual(reservations, expected_statuses)
        self.assertNotIn("_auth_user_id", client.session)
        self.assertFalse(SecurityLog.objects.exists())

    def test_verified_403_retains_failed_reservation(self):
        self.assert_rejection_settlement(403, "synthetic-wrong", ["f"])

    def test_verified_429_retains_failed_reservation(self):
        self.assert_rejection_settlement(429, "synthetic-wrong", ["f"])

    def test_preverification_403_and_429_remain_neutral(self):
        for status in (403, 429):
            with self.subTest(status=status):
                self.assert_rejection_settlement(status, "", [])

    def test_500_after_login_signal_retains_pending_and_request_authentication(self):
        from apps.core import views
        original = views.redirect

        def failed_response(*args, **kwargs):
            response = original(*args, **kwargs)
            response.status_code = 500
            return response

        client = self.browser()
        with patch("apps.core.views.redirect", side_effect=failed_response):
            response = self.post(client, "/login/")
        self.assertEqual(response.status_code, 500)
        request = response.wsgi_request
        self.assertTrue(request._shared_auth_attempt.succeeded)
        self.assertFalse(request._shared_auth_attempt.exception)
        self.assertTrue(request.user.is_authenticated)
        self.assertEqual(request.session.get("_auth_user_id"), str(self.member.pk))
        self.assertEqual(SecurityLog.objects.filter(action="login_success", organization=self.org).count(), 1)
        self.assertEqual([item["status"] for items in self.state()["pairs"].values() for item in items], ["p"])
        # SessionMiddleware runs later and does not save a 5xx response.

    def test_handled_exception_after_login_signal_retains_pending_and_session(self):
        middleware = list(settings.MIDDLEWARE)
        middleware.insert(middleware.index(self.guard._PATH), __name__ + "._HandledLoginFailureMiddleware")
        with override_settings(MIDDLEWARE=middleware):
            client = self.browser()
            with patch("apps.core.views.redirect", side_effect=_AfterLoginFailure("Controlled post-login failure")):
                response = self.post(client, "/login/")
        self.assertEqual(response.status_code, 200)
        request = response.wsgi_request
        self.assertTrue(request._shared_auth_attempt.succeeded)
        self.assertTrue(request._shared_auth_attempt.exception)
        self.assertTrue(request.user.is_authenticated)
        self.assertEqual(client.session.get("_auth_user_id"), str(self.member.pk))
        self.assertEqual(SecurityLog.objects.filter(action="login_success", organization=self.org).count(), 1)
        self.assertEqual([item["status"] for items in self.state()["pairs"].values() for item in items], ["p"])

    def test_broken_middleware_prerequisites_deny_before_accessing_user(self):
        auth_path = "django.contrib.auth.middleware.AuthenticationMiddleware"
        csrf_path = "django.middleware.csrf.CsrfViewMiddleware"
        current = list(settings.MIDDLEWARE)
        configurations = [
            [name for name in current if name != auth_path],
            [name for name in current if name != csrf_path],
            [name for name in current if name != auth_path] + [auth_path],
        ]
        resolved = resolve("/login/")
        guard = self.guard.SharedAuthenticationThrottleMiddleware(lambda request: HttpResponse())
        for middleware in configurations:
            with override_settings(MIDDLEWARE=middleware):
                request = RequestFactory().post("/login/")
                request.resolver_match = resolved
                self.assertFalse(hasattr(request, "user"))
                try:
                    response = guard.process_view(request, resolved.func, (), {})
                except AttributeError:
                    self.fail("Missing middleware must return generic503 before reading request.user")
                self.assertEqual(response.status_code, 503)
                self.assertEqual(response.content, b"Authentication temporarily unavailable.")
                self.assertFalse(hasattr(request, "_shared_auth_attempt"))
        self.assertEqual(list(self.operator.scan_iter(match=self.store.prefix + "peer:*")), [])

    def test_audit_sql_failure_isolated_with_enabled_guard(self):
        original = SecurityLog.objects.create
        def invalid_insert(**values):
            return original(**{**values, "src_ip": "synthetic-invalid-address"})
        client = self.browser()
        with transaction.atomic(), patch.object(SecurityLog.objects, "create", side_effect=invalid_insert), self.assertLogs("apps.core.views", level="WARNING") as records:
            self.assertEqual(self.post(client, "/login/").status_code, 302)
            self.assertEqual(client.session.get("_auth_user_id"), str(self.member.pk))
            self.assertFalse(connection.needs_rollback)
            self.assertTrue(get_user_model().objects.filter(pk=self.member.pk).exists())
        self.assertFalse(SecurityLog.objects.exists())
        self.assertIn("DataError", "\n".join(records.output))
        self.assertEqual(self.state()["pairs"], {})

    def test_readonly_and_tenant_restrictions_survive_login(self):
        client = self.browser()
        self.assertEqual(self.post(client, "/login/").status_code, 302)
        response = client.post("/org/settings/keys/", {"csrfmiddlewaretoken": client.cookies["csrftoken"].value, "action": "create"})
        self.assertEqual(response.status_code, 403)
        member = OrganizationMember.objects.get(user=self.member, organization=self.org)
        self.assertEqual(member.role, "readonly")
        self.assertFalse(member.can_manage_api_keys)
        self.member.refresh_from_db()
        self.assertFalse(self.member.is_staff or self.member.is_superuser)
        self.assertEqual(SecurityLog.objects.filter(action="login_success").count(), 1)

    def test_enabled_redirects_reject_external_and_https_downgrade(self):
        iteration = 0
        for route in ("/login/", "/accounts/login/"):
            for destination in ("https://external.invalid/", "http://siem.example.test/logs/"):
                iteration += 1
                with _redirect_diagnostic(self, route, iteration, "external" if destination.startswith("https:") else "downgrade") as observed:
                    client = self.browser(route, secure=True)
                    response = self.post(client, route + "?" + urlencode({"next": destination}), secure=True, HTTP_REFERER="https://siem.example.test/")
                    request = response.wsgi_request
                    observed.update(status=response.status_code,
                                    guard_control=bool(getattr(response, "_auth_throttle_control", False)),
                                    generic_unavailable_body=response.content == b"Authentication temporarily unavailable.",
                                    audit_enabled_after=settings.AUTH_AUDIT_ENABLED is True,
                                    storage_enabled_after=settings.AUTH_AUDIT_STORAGE_ENABLED is True,
                                    audit_context_present=hasattr(request, "_auth_audit_context"),
                                    csrf_done=bool(getattr(request, "csrf_processing_done", False)),
                                    request_user_present=hasattr(request, "user"),
                                    csrf_middleware_present="django.middleware.csrf.CsrfViewMiddleware" in settings.MIDDLEWARE,
                                    auth_middleware_present="django.contrib.auth.middleware.AuthenticationMiddleware" in settings.MIDDLEWARE)
                self.assertEqual(response.status_code, 302)
                self.assertEqual(response["Location"], "/dashboard/")

    def test_worker_store_reused_across_requests(self):
        first = self.guard.get_worker_store()
        for _ in range(3):
            client = self.browser()
            response = self.post(client, "/login/", password="")
            self.assertIs(response.wsgi_request._shared_auth_attempt.store, first)
            self.assertIs(self.guard.get_worker_store(), first)

    def test_fork_resets_dispatcher_without_closing_parent_pool(self):
        parent = self.guard.get_worker_store()
        self.assertTrue(parent._redis.ping())
        read_fd, write_fd = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(read_fd)
            try:
                child = self.guard.get_worker_store()
                result = child is not parent and self.guard._pid == os.getpid() and child._redis.ping()
                os.write(write_fd, b"ok" if result else b"failed")
            finally:
                os._exit(0)
        os.close(write_fd)
        with os.fdopen(read_fd, "rb") as output:
            result = output.read()
        _, status = os.waitpid(pid, 0)
        self.assertEqual(status, 0)
        self.assertEqual(result, b"ok")
        self.assertIs(self.guard.get_worker_store(), parent)
        self.assertTrue(parent._redis.ping())

    def test_inactive_and_colliding_accounts_remain_rejected(self):
        user_model = get_user_model()
        inactive = user_model.objects.create_user(email="inactive@example.test", username="inactive", password=self.password, is_active=False)
        collision = user_model.objects.create_user(email=self.member.email.upper(), username="collision", password=self.password)
        for user in (inactive, self.member):
            client = self.browser()
            self.assertEqual(self.post(client, "/login/", user=user).status_code, 200)
            self.assertNotIn("_auth_user_id", client.session)
        self.assertFalse(SecurityLog.objects.exists())
        self.assertEqual(OrganizationMember.objects.count(), 1)
        self.assertFalse(collision.is_staff or collision.is_superuser)

    def test_confirmation_get_head_preserve_another_authenticated_session(self):
        from allauth.account.models import EmailAddress, EmailConfirmationHMAC
        address = EmailAddress.objects.create(user=self.staff, email=self.staff.email, primary=True, verified=False)
        target = "/accounts/confirm-email/" + EmailConfirmationHMAC(address).key + "/"
        client = self.browser()
        self.assertEqual(self.post(client, "/login/").status_code, 302)
        original = client.session.session_key
        self.operator.delete(self.store.ready_key)
        for method in (client.get, client.head):
            self.assertEqual(method(target).status_code, 200)
            self.assertTrue(client.session.session_key == original)
            self.assertEqual(client.session.get("_auth_user_id"), str(self.member.pk))
            address.refresh_from_db()
            self.assertFalse(address.verified)

    def test_actual_redis_profile_acl_and_connection_refusal(self):
        info = self.operator.info()
        self.assertEqual(info["redis_version"], "7.4.11")
        self.assertEqual(int(info["maxmemory"]), 256 * 1024 * 1024)
        self.assertEqual(info["maxmemory_policy"], "noeviction")
        for command in (("SET", self.store.ready_key, "forbidden"), ("FLUSHDB",), ("CONFIG", "GET", "*")):
            with self.assertRaises(redis.exceptions.ResponseError):
                self.store._redis.execute_command(*command)
        self.assertTrue(self.operator.get(self.store.ready_key).decode() == self.store.fingerprint)
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            port = reserved.getsockname()[1]
            with override_settings(AUTH_THROTTLE_REDIS_URL="redis://127.0.0.1:" + str(port)):
                client = self.browser()
                start = time.monotonic()
                self.assertEqual(self.post(client, "/login/").status_code, 503)
                self.assertLess(time.monotonic() - start, .5)

    def test_sixteen_real_operations_exhaust_dispatcher_then_recover(self):
        """Hold real Redis replies while keeping socket progress below its timeout."""
        upstream = redis.Redis.from_url(os.environ["SIEM_THROTTLE_TEST_APPLICATION_URL"])
        release, filled = threading.Event(), threading.Event()
        lock = threading.Lock()
        active = 0

        def encode(value):
            if isinstance(value, list):
                return b"*%d\r\n" % len(value) + b"".join(encode(item) for item in value)
            if isinstance(value, int):
                return b":%d\r\n" % value
            if value is None:
                return b"$-1\r\n"
            return b"$%d\r\n" % len(value) + value + b"\r\n"

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                nonlocal active
                while True:
                    line = self.rfile.readline()
                    if not line:
                        return
                    count = int(line[1:])
                    parts = []
                    for _ in range(count):
                        length = int(self.rfile.readline()[1:])
                        parts.append(self.rfile.read(length))
                        self.rfile.read(2)
                    if parts[0].upper() != b"EVAL":
                        self.wfile.write(b"+OK\r\n")
                        self.wfile.flush()
                        continue
                    response = encode(upstream.execute_command(*parts))
                    with lock:
                        active += 1
                        if active == 16:
                            filled.set()
                    position = 0
                    while not release.is_set() and position < len(response) - 1:
                        self.wfile.write(response[position:position + 1])
                        self.wfile.flush()
                        position += 1
                        release.wait(.03)
                    self.wfile.write(response[position:])
                    self.wfile.flush()

        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = True
            request_queue_size = 32

        with Server(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with override_settings(AUTH_THROTTLE_REDIS_URL="redis://127.0.0.1:" + str(server.server_address[1])):
                    store = self.guard.get_worker_store()
                    client = self.browser()
                    with ThreadPoolExecutor(max_workers=16) as pool:
                        jobs = [pool.submit(store.admit, "127.0.0.1", "held-%d" % n) for n in range(16)]
                        try:
                            self.assertTrue(filled.wait(1))
                            with patch.object(get_user_model(), "check_password", side_effect=AssertionError("must not verify")):
                                self.assertEqual(self.post(client, "/login/").status_code, 503)
                        finally:
                            release.set()
                        self.assertTrue(all(job.result().status == "admitted" for job in jobs))
                    self.assertEqual(self.post(client, "/login/").status_code, 302)
                    self.assertEqual(client.session.get("_auth_user_id"), str(self.member.pk))
            finally:
                release.set()
                server.shutdown()
                thread.join(timeout=2)
                upstream.close()

    @override_settings(AUTH_AUDIT_ENABLED=True)
    def test_audit_and_shared_budgets_have_independent_request_contexts(self):
        import logging
        from apps.core.test_auth_audit import _Capture
        logger = logging.getLogger("siem.auth_audit")
        capture = _Capture()
        logger.addHandler(capture)
        self.addCleanup(logger.removeHandler, capture)
        routes = ("/login/", "/accounts/login/", "/secure-admin-panel/login/")
        for n in range(5):
            route = routes[n % 3]
            self.assertEqual(self.post(self.browser(route), route, password="synthetic-wrong").status_code, 200)
        self.assertEqual(len(capture.messages), 5)
        self.assertEqual(self.post(self.browser(), "/login/").status_code, 429)
        self.assertEqual(len(capture.messages), 5)
        self.operator.delete(self.store.ready_key)
        self.assertEqual(self.post(self.browser(), "/login/").status_code, 503)
        self.assertEqual(len(capture.messages), 5)
        self.assertEqual(len(next(iter(self.state()["pairs"].values()))), 5)
        self.assertFalse(SecurityLog.objects.exists())

    @override_settings(AUTH_AUDIT_ENABLED=True)
    def test_audit_success_does_not_reset_source_or_break_guard_settlement(self):
        import logging
        from apps.core.test_auth_audit import _Capture
        logger = logging.getLogger("siem.auth_audit")
        capture = _Capture()
        logger.addHandler(capture)
        self.addCleanup(logger.removeHandler, capture)
        client = self.browser()
        self.assertEqual(self.post(client, "/login/").status_code, 302)
        self.assertEqual(client.session.get("_auth_user_id"), str(self.member.pk))
        self.assertEqual(len(capture.messages), 1)
        event = json.loads(capture.messages[0])
        self.assertEqual(SecurityLog.objects.filter(metadata__event_id=event["event_id"]).count(), 1)
        self.assertEqual(self.state()["pairs"], {})
        self.assertLess(self.state()["source"], 30_000)

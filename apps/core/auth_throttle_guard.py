"""Disabled-by-default admission guard; shared quotas live only in ThrottleStore."""

from dataclasses import dataclass, field
import logging
import math
import os
import re
import threading
import time

from django.conf import settings
from django.core.exceptions import ValidationError
from django.contrib import admin
from django.contrib.admin.forms import AdminAuthenticationForm
from django.contrib.auth.forms import UsernameField
from django.contrib.auth.signals import user_logged_in, user_login_failed
from django.http import HttpResponse
from django.test.signals import setting_changed
from django.utils.deprecation import MiddlewareMixin
from django.views.decorators.debug import sensitive_variables

from .auth_throttle import ThrottleStore

logger = logging.getLogger(__name__)
_PATH = "apps.core.auth_throttle_guard.SharedAuthenticationThrottleMiddleware"
_NAMES = {"login": "custom", "account_login": "allauth", "admin:login": "admin"}
_CONFIG_NAMES = {"AUTH_THROTTLE_ENABLED", "AUTH_THROTTLE_REDIS_URL", "AUTH_THROTTLE_HMAC_KEY", "AUTH_THROTTLE_NAMESPACE"}
_pid = os.getpid()
_store = None
_config = None
_initialized = False
_store_lock = threading.Lock()
_warning_lock = threading.Lock()
_warnings = {}


def _reset_worker(close=False):
    global _pid, _store, _config, _initialized, _store_lock, _warning_lock, _warnings
    old, owner = _store, _pid
    _pid, _store, _config, _initialized = os.getpid(), None, None, False
    _store_lock, _warning_lock, _warnings = threading.Lock(), threading.Lock(), {}
    # Never reuse inherited dispatcher state or explicitly close a parent's pool.
    if close and old is not None and owner == os.getpid():
        old.close()


os.register_at_fork(after_in_child=_reset_worker)


def _settings_changed(sender, setting, **kwargs):
    if setting in _CONFIG_NAMES:
        _reset_worker(close=True)
        if admin.site.login_form is ObservedAdminAuthenticationForm:
            admin.site.login_form = None


setting_changed.connect(_settings_changed, dispatch_uid="siem.auth_throttle.settings", weak=False)


@sensitive_variables()
def get_worker_store():
    """One lazy, long-lived instance per PID; invalid enabled config fails closed."""
    global _store, _config, _initialized
    if getattr(settings, "AUTH_THROTTLE_ENABLED", False) is not True:
        return None
    if _pid != os.getpid():
        _reset_worker()
    try:
        url = settings.AUTH_THROTTLE_REDIS_URL
        encoded = settings.AUTH_THROTTLE_HMAC_KEY
        namespace = settings.AUTH_THROTTLE_NAMESPACE
        if not isinstance(url, str) or not url or len(url) > 4096:
            return None
        if not isinstance(encoded, str) or not re.fullmatch(r"[0-9a-fA-F]{64,256}", encoded):
            return None
        key = bytes.fromhex(encoded)
        configuration = (url, key, namespace)
    except (AttributeError, ValueError, TypeError):
        return None
    with _store_lock:
        if _initialized:
            # Reconfiguration requires a worker restart, never another quota.
            return _store if configuration == _config else None
        _initialized, _config = True, configuration
        try:
            _store = ThrottleStore(url, key, namespace)
        except (ValueError, TypeError):
            _store = None
        return _store


def _warn(route, category):
    # Only fixed route/reason combinations enter this bounded notification map.
    now = time.monotonic()
    with _warning_lock:
        previous, count = _warnings.get((route, category), (float("-inf"), 0))
        if now - previous < 60:
            _warnings[(route, category)] = (previous, count + 1)
            return
        _warnings[(route, category)] = (now, 0)
    logger.warning("authentication_throttle route=%s category=%s suppressed=%s", route, category, count)


@dataclass
class _Attempt:
    store: object = field(repr=False)
    ticket: object = field(repr=False)
    route: str
    verified: bool = False
    succeeded: bool = False
    exception: bool = False
    finished: bool = False


def mark_password_verification(request):
    from .auth_audit import observe
    observe(request, "entry")
    attempt = getattr(request, "_shared_auth_attempt", None)
    if attempt is not None:
        attempt.verified = True


class ObservedAdminAuthenticationForm(AdminAuthenticationForm):
    def confirm_login_allowed(self, user):
        # Authentication already returned a user; retain the normal staff gate.
        mark_password_verification(self.request)
        try:
            return super().confirm_login_allowed(user)
        except ValidationError:
            from .auth_audit import observe
            observe(self.request, "eligibility")
            raise


def _success(sender, request, **kwargs):
    attempt = getattr(request, "_shared_auth_attempt", None)
    if attempt is not None:
        attempt.succeeded = True


def _failed(sender, request, **kwargs):
    mark_password_verification(request)


user_logged_in.connect(_success, dispatch_uid="siem.auth_throttle.success", weak=False)
user_login_failed.connect(_failed, dispatch_uid="siem.auth_throttle.failed", weak=False)


def _deny(route, status, category, retry=30):
    _warn(route, category)
    text = "Too many authentication attempts." if status == 429 else "Authentication temporarily unavailable."
    response = HttpResponse(text, status=status, content_type="text/plain")
    response._auth_throttle_control = True
    response["Cache-Control"] = "no-store"
    response["Retry-After"] = str(max(1, retry))
    return response


class SharedAuthenticationThrottleMiddleware(MiddlewareMixin):
    def process_view(self, request, view_func, view_args, view_kwargs):
        enabled = getattr(settings, "AUTH_THROTTLE_ENABLED", False)
        if enabled is False or request.method != "POST":
            return None
        match = request.resolver_match
        route = _NAMES.get(match.view_name) if match else None
        if route is None:
            return None
        from . import views
        from allauth.account import app_settings
        from allauth.account.views import LoginView

        expected = {"custom": view_func is views.custom_login_view,
                    "allauth": getattr(view_func, "view_class", None) is LoginView,
                    "admin": view_func == admin.site.login}
        if not expected[route]:
            return _deny(route, 503, "view_contract")
        middleware = settings.MIDDLEWARE
        required = ("django.middleware.csrf.CsrfViewMiddleware", "django.contrib.auth.middleware.AuthenticationMiddleware")
        if enabled is not True or _PATH not in middleware or any(
                name not in middleware or middleware.index(name) >= middleware.index(_PATH) for name in required):
            return _deny(route, 503, "configuration")
        if request.user.is_authenticated and (route == "custom" or
                route == "allauth" and app_settings.AUTHENTICATED_LOGIN_REDIRECTS):
            return None
        if not getattr(request, "csrf_processing_done", False):
            return _deny(route, 503, "csrf_order")
        if route == "admin":
            if admin.site.login_form not in (None, ObservedAdminAuthenticationForm):
                return _deny(route, 503, "view_contract")
            admin.site.login_form = ObservedAdminAuthenticationForm
        peer = views.get_client_ip(request)
        if peer is None:
            return _deny(route, 503, "invalid_peer")
        store = get_worker_store()
        if store is None:
            return _deny(route, 503, "configuration")
        account = request.POST.get("login" if route == "allauth" else "username", "")
        if not isinstance(account, str) or len(account) > 4096:
            return _deny(route, 503, "input_guard")
        if route != "allauth":
            # Use the same transformation as the existing Django username field,
            # without altering POST data or performing credential verification.
            account = UsernameField(max_length=254).to_python(account)
        admitted = store.admit(peer, account, admin=route == "admin")
        if admitted.status == "limited":
            return _deny(route, 429, "limited", math.ceil(admitted.retry_after_ms / 1000))
        if admitted.status != "admitted":
            return _deny(route, 503, "dependency")
        request._shared_auth_attempt = _Attempt(store, admitted.ticket, route)
        return None

    def process_exception(self, request, exception):
        from .auth_audit import observe
        observe(request, "exception")
        attempt = getattr(request, "_shared_auth_attempt", None)
        if attempt is not None:
            attempt.exception = True

    def process_response(self, request, response):
        attempt = getattr(request, "_shared_auth_attempt", None)
        if attempt is None or attempt.finished:
            return response
        attempt.finished = True
        if attempt.ticket is None:
            return response
        if attempt.exception or response.status_code >= 500:
            return response  # Conservative pending reservation until expiry.
        # SessionMiddleware may still persist the session after this handler.
        if attempt.succeeded:
            outcome = "success"
        elif not attempt.verified:
            outcome = "neutral"
        else:
            outcome = "failure"
        try:
            settled = attempt.store.settle(attempt.ticket, outcome)
            if settled.status == "unavailable":
                _warn(attempt.route, "settlement")
        except Exception:
            # Preserve the view response, session and original audit producers.
            _warn(attempt.route, "settlement")
        return response

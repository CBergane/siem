"""Opt-in password audit observations; no credentials or request data are retained."""
from dataclasses import dataclass
import json
import logging
import uuid

from django.conf import settings
from django.contrib.auth.signals import user_logged_in, user_login_failed
from django.urls import Resolver404, resolve
from django.utils import timezone
from django.utils.deprecation import MiddlewareMixin

canonical_logger = logging.getLogger("siem.auth_audit")
logger = logging.getLogger(__name__)
_NAMES = {"login": "custom", "account_login": "allauth", "admin:login": "admin"}


def _warn(category):
    try:
        logger.warning("authentication_audit category=%s", category)
    except Exception:
        pass  # An unavailable diagnostic sink must not reverse authentication.


class AuthenticationAuditHandler(logging.StreamHandler):
    def handleError(self, record):
        # StreamHandler normally prints record/exception details on write errors.
        _warn("delivery")


class AuthenticationAuditWarningHandler(logging.StreamHandler):
    def handleError(self, record):
        # Never recurse or print chained exceptions when diagnostics also fail.
        pass


@dataclass
class _Context:
    route: str
    event_id: str
    route_verified: bool = False
    phase: str = "not_started"
    authentication_observed: bool = False
    actor_id: str | None = None
    eligibility_rejected: bool = False
    exception: bool = False
    finalized: bool = False


def owns_request(request):
    context = getattr(request, "_auth_audit_context", None)
    return isinstance(context, _Context) and context.route_verified


def observe(request, fact):
    context = getattr(request, "_auth_audit_context", None)
    if not owns_request(request) or context.finalized:
        return
    if fact == "entry" and context.phase == "not_started":
        context.phase = "entered"
    elif fact == "failure":
        context.phase = "backend_rejected"
    elif fact == "eligibility":
        context.eligibility_rejected = True
    elif fact == "exception":
        context.exception = True


def _success(sender, request, user, **kwargs):
    if not owns_request(request):
        return
    context = request._auth_audit_context
    if context.finalized:
        return
    # The approved User has an integer PK. Never format a User or credential dict.
    actor = str(user.pk) if type(user.pk) is int and -(2**63) <= user.pk < 2**63 else None
    if context.authentication_observed and context.actor_id != actor:
        context.actor_id = None
        context.exception = True
    else:
        context.actor_id = actor
    context.authentication_observed = True
    context.phase = "login_observed"


def _failure(sender, request, **kwargs):
    observe(request, "failure")


def register_observers():
    user_logged_in.connect(_success, dispatch_uid="siem.auth_audit.success", weak=False)
    user_login_failed.connect(_failure, dispatch_uid="siem.auth_audit.failure", weak=False)


def _route(match, callback):
    from django.contrib import admin
    from allauth.account.views import LoginView
    from .views import custom_login_view

    route = _NAMES.get(match.view_name)
    if (route == "custom" and callback is custom_login_view or
            route == "allauth" and getattr(callback, "view_class", None) is LoginView or
            route == "admin" and callback == admin.site.login):
        return route
    return None


def _install_admin_observer():
    from django.contrib import admin
    from .auth_throttle_guard import ObservedAdminAuthenticationForm

    if admin.site.login_form is None:
        admin.site.login_form = ObservedAdminAuthenticationForm
    elif admin.site.login_form is not ObservedAdminAuthenticationForm:
        _warn("admin_form_contract")


def _emit(payload):
    try:
        encoded = json.dumps(payload, ensure_ascii=True, separators=(",", ":"))
        if len(encoded.encode("ascii")) > 2048:
            _warn("serialization")
        elif not canonical_logger.isEnabledFor(logging.INFO) or not canonical_logger.hasHandlers():
            _warn("delivery")
        else:
            canonical_logger.info(encoded)
    except Exception:
        _warn("delivery")


def _project(payload):
    if payload["outcome"] != "authenticated" or payload["actor_id"] is None or payload["peer_ip"] is None:
        return
    if getattr(settings, "ENABLE_GEO_LOOKUP", False):
        _warn("enrichment_unapproved")
        return
    from django.db import transaction
    from apps.logs.models import SecurityLog
    from apps.organizations.models import OrganizationMember

    try:
        with transaction.atomic():
            organizations = list(OrganizationMember.objects.filter(
                user_id=int(payload["actor_id"]), is_active=True, deleted_at__isnull=True,
                organization__is_active=True, organization__deleted_at__isnull=True,
            ).values_list("organization_id", flat=True)[:2])
            if len(organizations) != 1:
                return
            SecurityLog.objects.create(
                organization_id=organizations[0], source_type="auth", source_host="siem-auth",
                timestamp=timezone.now(), src_ip=payload["peer_ip"], action="login_success", severity="low",
                reason="Password authentication accepted", raw_log="authn.password authenticated",
                metadata={"event": "login_success", "user_id": int(payload["actor_id"]),
                          "event_id": payload["event_id"], "attribution_observed_at": timezone.now().isoformat()},
            )
    except Exception:
        _warn("projection")


class AuthenticationAuditMiddleware(MiddlewareMixin):
    def process_request(self, request):
        if getattr(settings, "AUTH_AUDIT_ENABLED", False) is not True or request.method != "POST":
            return
        try:
            match = resolve(request.path_info, getattr(request, "urlconf", None))
        except Resolver404:
            return
        route = _route(match, match.func)
        if route is not None:
            request._auth_audit_context = _Context(route, str(uuid.uuid4()))
            if route == "admin":
                _install_admin_observer()

    def process_view(self, request, view_func, view_args, view_kwargs):
        context = getattr(request, "_auth_audit_context", None)
        if context is not None:
            context.route_verified = _route(request.resolver_match, view_func) == context.route

    def process_exception(self, request, exception):
        observe(request, "exception")

    def process_response(self, request, response):
        context = getattr(request, "_auth_audit_context", None)
        if not owns_request(request) or context.finalized:
            return response
        context.finalized = True
        if not getattr(request, "csrf_processing_done", False) or getattr(response, "_auth_throttle_control", False):
            return response
        if context.exception or response.status_code >= 500 or context.authentication_observed and response.status_code >= 400:
            category, outcome = "authn.error", "error"
            reason = "post_authentication_error" if context.authentication_observed else "authentication_error"
        elif context.authentication_observed:
            category, outcome, reason = "authn.password", "authenticated", "accepted"
        elif context.eligibility_rejected:
            category, outcome, reason = "authn.password", "eligibility_rejected", "admin_eligibility"
        elif context.phase == "backend_rejected" or context.phase == "entered" and context.route != "allauth":
            category, outcome, reason = "authn.password", "rejected", "credentials_rejected"
        elif context.phase == "entered":
            category, outcome, reason = "authn.password", "policy_rejected", "not_authenticated_after_password_flow"
        else:
            return response
        try:
            from .views import get_client_ip
            payload = {
                "schema_version": 1, "event_id": context.event_id, "occurred_at": timezone.now().isoformat(),
                "category": category, "outcome": outcome, "reason": reason, "route": context.route,
                "credential_phase": context.phase, "authentication_observed": context.authentication_observed,
                "actor_id": context.actor_id, "organization_id": None, "peer_ip": get_client_ip(request),
                "http_status": response.status_code,
            }
            _emit(payload)
            _project(payload)
        except Exception:
            _warn("finalization")
        return response

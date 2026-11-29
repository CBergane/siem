from .auth_audit import owns_request
# apps/core/views.py
import logging
import ipaddress
import os
import requests

from datetime import timedelta
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import login
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.http import JsonResponse, HttpResponseForbidden, HttpResponseRedirect
from django.shortcuts import redirect, render, get_object_or_404
from django.utils import timezone
from django.views.decorators.csrf import ensure_csrf_cookie
from django.views.generic import TemplateView
from django.core.cache import cache

from apps.logs.models import SecurityLog, ServerAlias
from apps.organizations.models import APIKey, Agent, Organization, OrganizationMember
from apps.alerts.services.validators import WebhookValidator

from .forms import EmailAuthenticationForm, JoinRequestForm
from .models import JoinRequest
from .auth_redirects import is_safe_auth_redirect

logger = logging.getLogger(__name__)


def health_check(_request):
    return JsonResponse({"status": "ok"})

def home(request):
    return redirect("landing")

def _get_client_ip(request):
    xff = request.META.get("HTTP_X_FORWARDED_FOR")
    if xff:
        return xff.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR")

def _notify_discord(join_req: JoinRequest):
    if os.getenv("ENABLE_DISCORD_NOTIFICATIONS", "").strip().lower() not in {"1", "true", "yes"}:
        return
    webhook = os.getenv("DISCORD_WEBHOOK_URL", "").strip()
    if not webhook:
        logger.warning("Discord notifications enabled but DISCORD_WEBHOOK_URL is not set.")
        return
    if not WebhookValidator.validate_url(webhook, 'discord')[0]:
        logger.warning("Discord join-request webhook destination rejected.")
        return

    content = (
        f"**New Request to Join**\n"
        f"Email: `{join_req.email}`\n"
        f"Name: {join_req.full_name or '-'}\n"
        f"Company: {join_req.company or '-'}\n"
        f"Message: {join_req.message or '-'}\n"
        f"IP: `{join_req.ip_address or '-'}`"
    )
    # keep it simple; if it fails we just skip
    try:
        response = requests.post(webhook, json={"content": content}, timeout=5, allow_redirects=False)
        if not 200 <= response.status_code < 300:
            logger.warning("Discord webhook failed with status %s", response.status_code)
    except Exception as exc:
        logger.warning("Discord webhook request failed category=%s", type(exc).__name__)

def request_join(request):
    # basic IP rate limit: 1 request / 60s per IP
    ip = _get_client_ip(request)
    rl_key = f"joinreq-ip:{ip}"
    if request.method == "POST" and cache.get(rl_key):
        messages.error(request, "Too many requests. Try again in a minute.")
        return redirect("request_join")

    if request.method == "POST":
        form = JoinRequestForm(request.POST)
        if form.is_valid():
            email = form.cleaned_data["email"].lower().strip()

            # 1 pending request per email (no spam)
            if JoinRequest.objects.filter(email=email, status=JoinRequest.Status.PENDING).exists():
                messages.info(request, "You already have a pending request. We’ll get back to you.")
                return redirect("request_join")

            jr = JoinRequest.objects.create(
                email=email,
                full_name=form.cleaned_data.get("full_name", "").strip(),
                company=form.cleaned_data.get("company", "").strip(),
                message=form.cleaned_data.get("message", "").strip(),
                ip_address=ip,
                user_agent=request.META.get("HTTP_USER_AGENT", ""),
                created_at=timezone.now(),
            )

            cache.set(rl_key, True, timeout=60)
            _notify_discord(jr)

            messages.success(request, "Request submitted! We’ll review it and get back to you.")
            return redirect("request_join")
    else:
        form = JoinRequestForm()

    return render(request, "core/request_join.html", {"form": form})

def super_join_requests(request):
    if not request.user.is_authenticated or not request.user.is_superuser:
        return HttpResponseForbidden("Forbidden")

    if request.method == "POST":
        join_request_id = request.POST.get("join_request_id")
        new_status = request.POST.get("status")
        if join_request_id and new_status in JoinRequest.Status.values:
            JoinRequest.objects.filter(id=join_request_id).update(status=new_status)
        return redirect("super_join_requests")

    join_requests = JoinRequest.objects.order_by("-created_at")
    return render(
        request,
        "core/super_join_requests.html",
        {"join_requests": join_requests, "status_choices": JoinRequest.Status.choices},
    )


def agents_placeholder(request):
    if not request.user.is_authenticated:
        return redirect("login")
    return render(request, "core/agents_placeholder.html")


def super_tenants(request):
    if not request.user.is_authenticated or not request.user.is_superuser:
        return HttpResponseForbidden("Forbidden")

    tier_limits = getattr(settings, "TIER_SERVER_LIMITS", {})

    if request.method == "POST":
        slug = request.POST.get("slug")
        new_tier = request.POST.get("subscription_tier")
        is_active = request.POST.get("is_active") == "1"
        if slug and new_tier in tier_limits:
            Organization.objects.filter(slug=slug).update(
                subscription_tier=new_tier,
                is_active=is_active,
            )
        return redirect("super_tenants")

    rows = []
    for org in Organization.objects.order_by("name"):
        rows.append({
            "org": org,
            "member_count": OrganizationMember.objects.filter(organization=org).count(),
            "api_key_count": APIKey.objects.filter(organization=org).count(),
            "server_count": ServerAlias.objects.filter(organization=org).count(),
            "agent_count": Agent.objects.filter(organization=org).count(),
            "allowed_servers": tier_limits.get(org.subscription_tier, 0),
        })

    return render(
        request,
        "core/super_tenants.html",
        {
            "rows": rows,
            "tier_choices": Organization._meta.get_field("subscription_tier").choices,
        },
    )


def super_tenant_detail(request, slug):
    if not request.user.is_authenticated or not request.user.is_superuser:
        return HttpResponseForbidden("Forbidden")

    org = get_object_or_404(Organization, slug=slug)
    members = OrganizationMember.objects.filter(organization=org).select_related("user").order_by("user__email")

    context = {
        "org": org,
        "members": members,
        "api_key_count": APIKey.objects.filter(organization=org).count(),
        "server_count": ServerAlias.objects.filter(organization=org).count(),
        "agent_count": Agent.objects.filter(organization=org).count(),
    }
    return render(request, "core/super_tenant_detail.html", context)


class LandingPageView(TemplateView):
    template_name = "core/landing.html"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["stats"] = {
            "organizations": Organization.objects.count(),
            "servers": ServerAlias.objects.count(),
            "threats_blocked": SecurityLog.objects.filter(
                action="blocked",
                timestamp__gte=timezone.now() - timedelta(days=30),
            ).count(),
            "uptime": 99.9,
            "response_time": 50,
        }
        return context


def get_client_ip(request) -> str | None:
    peer = request.META.get("REMOTE_ADDR")
    # Scoped IPv6 values are not valid identities for the existing PostgreSQL field.
    if not isinstance(peer, str) or "%" in peer:
        return None
    try:
        return str(ipaddress.ip_address(peer))
    except ValueError:
        return None


def get_user_organization(user):
    member = (
        OrganizationMember.objects.filter(user=user)
        .select_related("organization")
        .first()
    )
    return member.organization if member else None


@ensure_csrf_cookie
def custom_login_view(request):
    if request.user.is_authenticated:
        return redirect("dashboard:overview")

    if request.method == "POST":
        form = EmailAuthenticationForm(request, data=request.POST)
        ip_address = get_client_ip(request)

        if form.is_valid():
            user = form.get_user()
            login(request, user)
            messages.success(request, f"Welcome back, {user.get_username()}!")

            if not owns_request(request):
                org = get_user_organization(user)

                if ip_address is None:
                    logger.warning("login_success SecurityLog unavailable category=invalid_peer")
                # Only log if org exists (organization is NOT NULL)
                elif org:
                    try:
                        with transaction.atomic():
                            SecurityLog.objects.create(
                                organization=org,
                                source_type="auth",
                                source_host=request.get_host(),
                                timestamp=timezone.now(),
                                src_ip=ip_address,
                                user_agent=request.META.get("HTTP_USER_AGENT", ""),
                                action="login_success",
                                severity="low",
                                reason=f"User {user.get_username()} authenticated successfully",
                                raw_log=f"login_success user={user.get_username()} ip={ip_address}",
                                metadata={"event": "login_success", "user_id": user.pk},
                            )
                    except Exception as e:
                        logger.warning("Could not create login_success SecurityLog category=%s", type(e).__name__)

            # Remember me
            if not request.POST.get("remember_me"):
                request.session.set_expiry(0)

            # Redirect next or dashboard overview (same for all users)
            next_url = request.GET.get("next", "")
            if is_safe_auth_redirect(request, next_url):
                return HttpResponseRedirect(next_url.strip())
            return redirect("dashboard:overview")

        messages.error(request, "Invalid username or password.")
        if not owns_request(request):
            logger.warning("Failed login attempt ip=%s", ip_address or "[unavailable]")

    else:
        form = EmailAuthenticationForm()

    return render(request, "registration/login.html", {"form": form})


@login_required
def dashboard_redirect(request):
    # Always send everyone to the dashboard overview.
    return redirect("dashboard:overview")

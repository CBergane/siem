"""
Views for alerts app.
"""
import logging

from django.contrib.auth.decorators import login_required
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib import messages
from django.core.exceptions import BadRequest
from django.core.paginator import Paginator
from django.urls import reverse
from django.utils import timezone
from urllib.parse import urlencode
from uuid import UUID
from django.views.decorators.http import require_http_methods
from django.db.models import Count, Q
from django.db import DatabaseError, transaction
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from .models import NotificationChannel, AlertRule, AlertHistory
from .services.encryption import WebhookEncryption
from .services.validators import WebhookValidator
from apps.logs.models import SecurityLog
from apps.organizations.scope import security_org_ids
from apps.logs.windows import event_window
from .presentation import alert_snapshot

logger = logging.getLogger(__name__)


def _alerts_redirect(request, view, **kwargs):
    url = reverse(view, kwargs=kwargs)
    query = request.GET.urlencode()
    return redirect(url + ("?" + query if query else ""))


def _display_context(request, org_ids):
    memberships = list(request.user.organization_memberships.filter(
        is_active=True, organization_id__in=org_ids,
        role__in=['owner', 'admin', 'analyst']).select_related('organization'))
    return {
        'scope_query': ('?' + urlencode({'org': request.GET['org']})) if 'org' in request.GET else '',
        'mutation_query': ('?' + request.GET.urlencode()) if request.GET else '',
        'writer_org_ids': {m.organization_id for m in memberships},
        'rule_writer_org_ids': {m.organization_id for m in memberships if m.can_create_alerts},
        'create_memberships': [m for m in memberships if m.can_create_alerts],
        'channel_memberships': memberships,
    }


# ============================================================================
# INTEGRATIONS VIEWS
# ============================================================================

@login_required
def integrations_list(request):
    """
    List all notification channels for user's organizations.
    """
    # Get user's organizations
    user_orgs = security_org_ids(request)
    
    # Get notification channels
    channels = NotificationChannel.objects.filter(
        organization_id__in=user_orgs
    ).select_related('organization', 'created_by')
    
    # Group by organization
    channels_by_org = {}
    for channel in channels:
        org_id = channel.organization.id
        if org_id not in channels_by_org:
            channels_by_org[org_id] = {
                'organization': channel.organization,
                'channels': []
            }
        
        # Mask webhook URL for display
        if channel.channel_type in ['slack', 'discord', 'webhook']:
            webhook_url = channel.config.get('webhook_url', '')
            if webhook_url:
                # Decrypt and mask
                try:
                    decrypted = WebhookEncryption.decrypt(webhook_url)
                    channel.masked_url = WebhookEncryption.mask_url(decrypted, show_chars=12)
                except:
                    channel.masked_url = "***"
        
        channels_by_org[org_id]['channels'].append(channel)
    
    context = _display_context(request, user_orgs)
    context['channels_by_org'] = channels_by_org
    for data in channels_by_org.values():
        data['can_manage'] = data['organization'].pk in context['writer_org_ids']
    
    return render(request, 'alerts/integrations_list.html', context)


@login_required
@require_http_methods(["GET", "POST"])
@sensitive_post_parameters("webhook_url")
@sensitive_variables("webhook_url", "encrypted_url", "config")
def add_channel(request, org_id):
    """
    Add new notification channel.
    """
    # Verify user has access to organization
    membership = request.user.organization_memberships.filter(
        organization_id__in=security_org_ids(request),
        organization_id=org_id,
        is_active=True,
        role__in=['owner', 'admin', 'analyst']
    ).first()
    
    if not membership:
        messages.error(request, "You don't have access to this organization.")
        return _alerts_redirect(request, 'alerts:integrations_list')
    
    organization = membership.organization
    
    if request.method == 'POST':
        channel_type = request.POST.get('channel_type')
        name = request.POST.get('name')
        
        # Validate based on channel type
        if channel_type == 'email':
            # Email configuration
            recipients = request.POST.get('recipients', '').split(',')
            recipients = [email.strip() for email in recipients if email.strip()]
            
            # Validate emails
            is_valid, error = WebhookValidator.validate_email_list(recipients)
            if not is_valid:
                messages.error(request, f"Invalid email: {error}")
                return _alerts_redirect(request, 'alerts:add_channel', org_id=org_id)
            
            config = {
                'recipients': recipients
            }
        
        elif channel_type in ['slack', 'discord', 'webhook']:
            # Webhook configuration
            webhook_url = request.POST.get('webhook_url', '').strip()
            
            # Validate webhook URL
            is_valid, error = WebhookValidator.validate_url(webhook_url, channel_type)
            if not is_valid:
                messages.error(request, f"Invalid webhook URL: {error}")
                return _alerts_redirect(request, 'alerts:add_channel', org_id=org_id)
            
            # Encrypt webhook URL
            try:
                encrypted_url = WebhookEncryption.encrypt(webhook_url)
            except Exception as exc:
                logger.error("Webhook configuration encryption failed org=%s category=%s", org_id, type(exc).__name__)
                messages.error(request, "Could not save notification channel.")
                return _alerts_redirect(request, 'alerts:add_channel', org_id=org_id)
            
            config = {
                'webhook_url': encrypted_url
            }
        
        else:
            messages.error(request, "Invalid channel type.")
            return _alerts_redirect(request, 'alerts:add_channel', org_id=org_id)
        
        # Create channel
        try:
            with transaction.atomic():
                channel = NotificationChannel.objects.create(
                    organization=organization,
                    channel_type=channel_type,
                    name=name,
                    config=config,
                    created_by=request.user,
                    enabled=True,
                    verified=False
                )
        except DatabaseError as exc:
            logger.error("Notification channel storage failed org=%s category=%s", org_id, type(exc).__name__)
            messages.error(request, "Could not save notification channel.")
            return _alerts_redirect(request, 'alerts:add_channel', org_id=org_id)
        
        messages.success(request, f"Added {channel.get_channel_type_display()} channel: {name}")
        return _alerts_redirect(request, 'alerts:integrations_list')
    
    context = {
        **_display_context(request, [organization.pk]),
        'organization': organization,
    }
    
    return render(request, 'alerts/add_channel.html', context)


@login_required
@require_http_methods(["POST"])
def delete_channel(request, channel_id):
    """
    Delete notification channel.
    """
    # Get user's organizations
    user_orgs = request.user.organization_memberships.filter(
        organization_id__in=security_org_ids(request),
        is_active=True,
        role__in=['owner', 'admin', 'analyst']
    ).values_list('organization_id', flat=True)
    
    channel = get_object_or_404(
        NotificationChannel,
        id=channel_id,
        organization_id__in=user_orgs
    )
    
    channel_name = channel.name
    channel.delete()
    
    messages.success(request, f"Deleted channel: {channel_name}")
    return _alerts_redirect(request, 'alerts:integrations_list')


@login_required
@require_http_methods(["POST"])
def test_channel(request, channel_id):
    """
    Test notification channel by sending test message.
    """
    # Get user's organizations
    user_orgs = request.user.organization_memberships.filter(
        organization_id__in=security_org_ids(request),
        is_active=True,
        role__in=['owner', 'admin', 'analyst']
    ).values_list('organization_id', flat=True)
    
    channel = get_object_or_404(
        NotificationChannel,
        id=channel_id,
        organization_id__in=user_orgs
    )
    
    # Import notifier service
    try:
        from .services.notifiers import NotificationService
        
        success = NotificationService.send_test_notification(channel)
        
        if success:
            channel.verified = True
            channel.save()
            messages.success(request, f"Test successful! Channel {channel.name} is working.")
        else:
            messages.error(request, f"Test failed for channel {channel.name}. Please check configuration.")
    
    except Exception:
        messages.error(request, "Test failed. Check the channel configuration.")

    return _alerts_redirect(request, 'alerts:integrations_list')


@login_required
@require_http_methods(["POST"])
def toggle_channel(request, channel_id):
    """
    Enable/disable notification channel.
    """
    # Get user's organizations
    user_orgs = request.user.organization_memberships.filter(
        organization_id__in=security_org_ids(request),
        is_active=True,
        role__in=['owner', 'admin', 'analyst']
    ).values_list('organization_id', flat=True)
    
    channel = get_object_or_404(
        NotificationChannel,
        id=channel_id,
        organization_id__in=user_orgs
    )
    
    channel.enabled = not channel.enabled
    channel.save()
    
    status = "enabled" if channel.enabled else "disabled"
    messages.success(request, f"Channel {channel.name} {status}.")
    
    return _alerts_redirect(request, 'alerts:integrations_list')


# ============================================================================
# ALERT RULES VIEWS
# ============================================================================

@login_required
def alert_rules_list(request):
    """
    List all alert rules for user's organizations.
    """
    # Get user's organizations
    user_orgs = security_org_ids(request)
    
    # Get alert rules
    rules = AlertRule.objects.filter(
        organization_id__in=user_orgs
    ).select_related('organization', 'created_by')
    
    # Get recent alert history
    recent_alerts = AlertHistory.objects.filter(
        organization_id__in=user_orgs
    ).select_related('organization', 'alert_rule').order_by('-triggered_at')[:10]
    
    context = _display_context(request, user_orgs)
    summary = rules.aggregate(total=Count('pk'), enabled=Count('pk', filter=Q(enabled=True)))
    summary['disabled'] = summary['total'] - summary['enabled']
    for rule in rules:
        rule.can_manage = rule.organization_id in context['rule_writer_org_ids']
        rule.org_query = '?' + urlencode({'org': str(rule.organization_id)})
    context.update(rules=rules, recent_alerts=recent_alerts, rule_summary=summary)
    
    return render(request, 'alerts/alert_rules_list.html', context)


@login_required
@require_http_methods(["GET", "POST"])
def create_alert_rule(request, org_id):
    """
    Create new alert rule.
    """
    # Verify user has access to organization
    membership = request.user.organization_memberships.filter(
        organization_id__in=security_org_ids(request),
        organization_id=org_id,
        is_active=True,
        role__in=['owner', 'admin', 'analyst'],
        can_create_alerts=True
    ).first()
    
    if not membership:
        messages.error(request, "You don't have access to this organization.")
        return _alerts_redirect(request, 'alerts:alert_rules_list')
    
    organization = membership.organization
    
    # Get available notification channels
    channels = NotificationChannel.objects.filter(
        organization=organization,
        enabled=True
    )
    
    if request.method == 'POST':
        # Basic info
        name = request.POST.get('name')
        description = request.POST.get('description', '')
        
        # Condition
        condition_type = request.POST.get('condition_type', 'count')
        threshold = int(request.POST.get('threshold', 10))
        time_window_minutes = int(request.POST.get('time_window_minutes', 5))
        
        # Filters
        source_type = request.POST.get('source_type', '')
        action = request.POST.get('action', '')
        severity = request.POST.get('severity', '')
        country_code = request.POST.get('country_code', '')
        ip_address = request.POST.get('ip_address', '') or None
        
        # Notifications
        selected_channels = request.POST.getlist('notification_channels')
        notification_channels = []
        
        for channel_id in selected_channels:
            try:
                channel = NotificationChannel.objects.get(
                    id=channel_id,
                    organization=organization
                )
                notification_channels.append({
                    'channel_id': str(channel.id),
                    'channel_type': channel.channel_type,
                    'channel_name': channel.name
                })
            except NotificationChannel.DoesNotExist:
                pass
        
        # Cooldown
        cooldown_minutes = int(request.POST.get('cooldown_minutes', 15))
        
        # Create rule
        rule = AlertRule.objects.create(
            organization=organization,
            name=name,
            description=description,
            enabled=True,
            condition_type=condition_type,
            source_type=source_type,
            action=action,
            severity=severity,
            country_code=country_code,
            ip_address=ip_address,
            threshold=threshold,
            time_window_minutes=time_window_minutes,
            notification_channels=notification_channels,
            cooldown_minutes=cooldown_minutes,
            created_by=request.user
        )
        
        messages.success(request, f"Created alert rule: {name}")
        return _alerts_redirect(request, 'alerts:alert_rules_list')
    
    source_types = SecurityLog.objects.filter(
        organization_id=org_id
    ).values_list('source_type', flat=True).distinct().order_by('source_type')

    # Actions - distinct and ordered
    actions = SecurityLog.objects.filter(
        organization_id=org_id
    ).values_list('action', flat=True).distinct().order_by('action')

    # Severities - distinct and ordered
    severities = SecurityLog.objects.filter(
        organization_id=org_id
    ).values_list('severity', flat=True).distinct().order_by('severity')

    # Countries - distinct, ordered, exclude empty
    countries = SecurityLog.objects.filter(
        organization_id=org_id,
        geo_enriched=True
    ).exclude(
        country_code__in=['', 'XX']
    ).values('country_code', 'country_name').distinct().order_by('country_name')
     
    context = {
        **_display_context(request, [organization.pk]),
        'organization': organization,
        'channels': channels,
        'source_types': source_types,
        'actions': actions,
        'severities': severities,
        'countries': countries,
    }
    
    return render(request, 'alerts/create_alert_rule.html', context)


@login_required
@require_http_methods(["POST"])
def delete_alert_rule(request, rule_id):
    """
    Delete alert rule.
    """
    # Get user's organizations
    user_orgs = request.user.organization_memberships.filter(
        organization_id__in=security_org_ids(request),
        is_active=True,
        role__in=['owner', 'admin', 'analyst'],
        can_create_alerts=True
    ).values_list('organization_id', flat=True)
    
    rule = get_object_or_404(
        AlertRule,
        id=rule_id,
        organization_id__in=user_orgs
    )
    
    rule_name = rule.name
    rule.delete()
    
    messages.success(request, f"Deleted alert rule: {rule_name}")
    return _alerts_redirect(request, 'alerts:alert_rules_list')


@login_required
@require_http_methods(["POST"])
def toggle_alert_rule(request, rule_id):
    """
    Enable/disable alert rule.
    """
    # Get user's organizations
    user_orgs = request.user.organization_memberships.filter(
        organization_id__in=security_org_ids(request),
        is_active=True,
        role__in=['owner', 'admin', 'analyst'],
        can_create_alerts=True
    ).values_list('organization_id', flat=True)
    
    rule = get_object_or_404(
        AlertRule,
        id=rule_id,
        organization_id__in=user_orgs
    )
    
    rule.enabled = not rule.enabled
    rule.save()
    
    status = "enabled" if rule.enabled else "disabled"
    messages.success(request, f"Alert rule {rule.name} {status}.")
    
    return _alerts_redirect(request, 'alerts:alert_rules_list')


@login_required
def alert_history(request):
    """
    View alert history.
    """
    org_ids = security_org_ids(request)
    context = _display_context(request, org_ids)
    alerts = AlertHistory.objects.filter(organization_id__in=org_ids).select_related(
        'organization', 'alert_rule', 'acknowledged_by').order_by('-triggered_at', '-pk')
    hours = request.GET.get('hours', '24')
    _, start, end = event_window(24 if hours == 'all' else hours)
    if hours != 'all':
        alerts = alerts.filter(triggered_at__gte=start, triggered_at__lte=end)
    rule_id = request.GET.get('rule', '')
    severity = request.GET.get('severity', '')
    acknowledged = request.GET.get('acknowledged', '')
    if rule_id:
        try:
            rule_id = str(UUID(rule_id))
        except ValueError:
            raise BadRequest('Invalid alert rule identifier') from None
        alerts = alerts.filter(alert_rule_id=rule_id)
    if severity:
        alerts = alerts.filter(severity=severity)
    if acknowledged not in ('', 'yes', 'no'):
        raise BadRequest('Invalid acknowledgment filter')
    if acknowledged:
        alerts = alerts.filter(acknowledged=(acknowledged == 'yes'))
    summary = alerts.aggregate(
        total=Count('pk'), unacknowledged=Count('pk', filter=Q(acknowledged=False)),
        high_critical=Count('pk', filter=Q(severity__in=['high', 'critical'])))
    page = Paginator(alerts, 50).get_page(request.GET.get('page'))
    for alert in page:
        alert.can_acknowledge = alert.organization_id in context['writer_org_ids']
        alert.snapshot = alert_snapshot(alert)
        for ip in alert.snapshot['ips']:
            ip['url'] = reverse('logs:list') + '?' + urlencode(
                {'org': str(alert.organization_id), 'ip': ip['ip']})
    from apps.incidents.presentation import add_alert_incident_actions
    add_alert_incident_actions(page, org_ids, context['writer_org_ids'])
    query = request.GET.copy()
    query.pop('page', None)
    def page_url(number):
        params = query.copy()
        params['page'] = number
        return '?' + params.urlencode()
    rules = AlertRule.objects.filter(organization_id__in=org_ids)
    context.update(
        page_obj=page, rules=rules,
        selected_rule_unavailable=bool(rule_id) and not rules.filter(pk=rule_id).exists(),
        summary=summary, hours=hours, severity=severity, acknowledged=acknowledged,
        selected_rule=rule_id, window_start=start, window_end=end,
        window_label={'24': 'Last 24 hours', '72': 'Last 3 days', '168': 'Last 7 days',
                      'all': 'All time (all stored timestamps)'}.get(hours, 'Last ' + hours + ' hours'),
        previous_url=page_url(page.previous_page_number()) if page.has_previous() else '',
        next_url=page_url(page.next_page_number()) if page.has_next() else '')

    return render(request, 'alerts/alert_history.html', context)


@login_required
@require_http_methods(["POST"])
def acknowledge_alert(request, alert_id):
    """
    Acknowledge an alert.
    """
    # Get user's organizations
    user_orgs = request.user.organization_memberships.filter(
        organization_id__in=security_org_ids(request),
        is_active=True,
        role__in=['owner', 'admin', 'analyst']
    ).values_list('organization_id', flat=True)
    
    alert = get_object_or_404(
        AlertHistory,
        id=alert_id,
        organization_id__in=user_orgs
    )
    
    now = timezone.now()
    changed = AlertHistory.objects.filter(pk=alert.pk, acknowledged=False).update(
        acknowledged=True, acknowledged_by=request.user, acknowledged_at=now, updated_at=now)
    if changed:
        messages.success(request, "Alert acknowledged. This does not resolve an incident.")
    else:
        messages.info(request, "Alert was already acknowledged; the original record is preserved.")
    return _alerts_redirect(request, 'alerts:alert_history')

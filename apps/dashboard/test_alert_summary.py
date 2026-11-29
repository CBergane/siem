"""AlertHistory context stays separate from SecurityLog dashboard statistics."""
from datetime import timedelta, timezone as utc
from html.parser import HTMLParser
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from django.contrib.auth import get_user_model
from django.test import Client, TestCase
from django.urls import reverse
from django.utils import timezone

from apps.alerts.models import AlertHistory, AlertRule
from apps.logs.models import SecurityLog, ServerAlias
from apps.logs.windows import event_window
from apps.organizations.models import Organization, OrganizationMember


class PanelHTML(HTMLParser):
    def __init__(self, response):
        super().__init__()
        html = response.content.decode()
        self.panel = html.split('id="dashboard-alerts"', 1)[1].split('</section>', 1)[0]
        self.links = []
        self.feed('<section ' + self.panel + '</section>')

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'a':
            self.links.append(attrs['href'])


class DashboardAlertSummaryTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = get_user_model().objects.create_user(username='summary-user', email='summary@example.invalid')
        cls.org = Organization.objects.create(name='Alpha summary', slug='alpha-summary')
        cls.other = Organization.objects.create(name='Beta private', slug='beta-private')
        cls.member = OrganizationMember.objects.create(user=cls.user, organization=cls.org, role='analyst')
        cls.rule = AlertRule.objects.create(organization=cls.org, name='Authentication rule')
        cls.foreign_rule = AlertRule.objects.create(organization=cls.other, name='Foreign private alert')
        cls.host = 'alpha-edge'
        ServerAlias.objects.create(organization=cls.org, original_hostname=cls.host,
                                   display_name='Alpha edge', created_by=cls.user)

    def setUp(self):
        self.client.force_login(self.user)
        self.now = timezone.now().astimezone(utc.utc)
        self.url = reverse('dashboard:overview')

    def alert(self, *, rule=None, offset=-timedelta(minutes=5), **values):
        rule = rule or self.rule
        alert = AlertHistory.objects.create(organization=rule.organization, alert_rule=rule,
                                            event_count=999999, **values)
        AlertHistory.objects.filter(pk=alert.pk).update(triggered_at=self.now + offset)
        return alert

    def page(self, **query):
        with patch('apps.logs.windows.timezone.now', return_value=self.now):
            return self.client.get(self.url, query)

    def test_zero_one_and_many_counts_use_rows_and_cap_recent_list_at_five(self):
        response = self.page()
        self.assertEqual(response.context['alert_summary'], {'unacknowledged': 0, 'high_critical': 0})
        self.assertContains(response, 'No unacknowledged alerts in the last 24 hours')
        first = self.alert(severity='critical')
        response = self.page()
        self.assertEqual(response.context['alert_summary'], {'unacknowledged': 1, 'high_critical': 1})
        self.assertEqual([row.pk for row in response.context['recent_unacknowledged_alerts']], [first.pk])
        for severity in ('high', 'medium', 'low', 'critical', 'other', 'high'):
            self.alert(severity=severity)
        self.alert(acknowledged=True, severity='critical')
        self.alert(rule=self.foreign_rule, severity='critical')
        response = self.page()
        self.assertEqual(response.context['alert_summary'], {'unacknowledged': 7, 'high_critical': 4})
        recent = list(response.context['recent_unacknowledged_alerts'])
        self.assertEqual(len(recent), 5)
        self.assertEqual([r.pk for r in recent], sorted([r.pk for r in recent], reverse=True))
        panel = PanelHTML(response)
        self.assertNotIn('999999', panel.panel)
        self.assertNotContains(response, self.foreign_rule.name)

    def test_single_utc_reference_inclusive_bounds_and_future_exclusion(self):
        for offset in (-timedelta(hours=24, microseconds=1), -timedelta(hours=24),
                       timedelta(), timedelta(microseconds=1)):
            self.alert(offset=offset, severity='high')
        with patch('apps.logs.windows.timezone.now', return_value=self.now), \
                patch('apps.dashboard.views.event_window', wraps=event_window) as window:
            response = self.client.get(self.url)
        self.assertEqual(response.context['alert_summary'], {'unacknowledged': 2, 'high_critical': 2})
        self.assertEqual(response.context['alert_window_start'], self.now - timedelta(hours=24))
        self.assertEqual(response.context['alert_window_end'], self.now)
        self.assertEqual(window.call_count, 1, 'Reuse the existing window; session loading also reads the clock')
        self.assertContains(response, 'Last 24 hours · UTC · at page load')
        self.assertEqual(self.page(hours=168).context['alert_summary']['unacknowledged'], 2)

    def test_all_roles_and_capabilities_share_read_scope_without_mutation_controls(self):
        self.alert(severity='high')
        self.alert(rule=self.foreign_rule, severity='critical')
        secondary = OrganizationMember.objects.create(user=self.user, organization=self.other, role='readonly', is_active=False)
        for role in ('owner', 'admin', 'analyst', 'readonly'):
            for flag in (False, True):
                for org, member, foreign in ((self.org, self.member, self.other), (self.other, secondary, self.org)):
                    with self.subTest(role=role, flag=flag, org=org.slug):
                        OrganizationMember.objects.filter(user=self.user).update(is_active=False)
                        OrganizationMember.objects.filter(pk=member.pk).update(is_active=True, role=role, can_create_alerts=flag)
                        self.assertEqual(self.page(org=str(foreign.pk)).status_code, 403)
                        response = self.page(org=str(org.pk))
                        self.assertEqual(response.context['alert_summary']['unacknowledged'], 1)
                        self.assertNotIn('method="post"', PanelHTML(response).panel)
        OrganizationMember.objects.filter(user=self.user).update(is_active=True)
        self.assertEqual(self.page().context['alert_summary']['unacknowledged'], 2)
        self.assertEqual(self.page(org=self.org.slug).context['alert_summary']['unacknowledged'], 1)
        self.assertEqual(self.page(org=self.other.slug).context['alert_summary']['unacknowledged'], 1)

    def test_superuser_one_both_neither_and_revoked_deleted_context(self):
        self.user.is_superuser = True
        self.user.save()
        self.alert(severity='critical')
        self.alert(rule=self.foreign_rule, severity='critical')
        self.assertEqual(self.page().context['alert_summary']['unacknowledged'], 1)
        other = OrganizationMember.objects.create(user=self.user, organization=self.other, role='readonly')
        self.assertEqual(self.page().status_code, 403)
        for org in (self.org, self.other):
            response = self.page(org=str(org.pk))
            self.assertEqual(response.context['alert_summary']['unacknowledged'], 1)
            self.assertEqual({r.organization_id for r in response.context['recent_unacknowledged_alerts']}, {org.pk})
        for changes in ({'is_active': False}, {'is_active': True, 'deleted_at': self.now}):
            OrganizationMember.all_objects.filter(pk=other.pk).update(**changes)
            self.assertEqual(self.page(org=self.other.slug).status_code, 403)
        self.member.delete()
        response = self.page()
        self.assertEqual(response.context['alert_summary']['unacknowledged'], 0)
        self.assertNotContains(response, self.rule.name)
        self.assertEqual(self.page(org=self.org.slug).status_code, 403)

    def test_invalid_and_duplicate_organization_selection_and_anonymous_access(self):
        for selection in ('invalid', '', [str(self.org.pk), str(self.org.pk)]):
            self.assertEqual(self.page(org=selection).status_code, 403)
        self.client.logout()
        self.assertEqual(self.client.get(self.url).status_code, 302)

    def test_alerts_ignore_server_and_do_not_change_event_statistics_or_endpoints(self):
        SecurityLog.objects.create(organization=self.org, source_type='auth', source_host=self.host,
            timestamp=self.now, action='login_success', severity='low', src_ip='192.0.2.10', raw_log='Synthetic')
        SecurityLog.objects.create(organization=self.org, source_type='auth', source_host='alpha-other',
            timestamp=self.now, action='deny', severity='high', src_ip='192.0.2.11', raw_log='Synthetic')
        before = self.page(server=self.host)
        paths = ['/dashboard/partials/stats/', '/dashboard/api/timeline/', '/dashboard/api/geographic/']
        with patch('apps.logs.windows.timezone.now', return_value=self.now):
            endpoint_bodies = {path: self.client.get(path, {'server': self.host}).content for path in paths}
        self.alert(severity='critical')
        self.alert(severity='high', acknowledged=True)
        self.alert(rule=self.foreign_rule, severity='critical')
        after = self.page(server=self.host)
        for key in ('total_logs', 'critical_count', 'blocked_count', 'action_stats', 'severity_stats', 'source_stats'):
            self.assertEqual(before.context[key], after.context[key], key)
        self.assertEqual(after.context['total_logs'], 1)
        self.assertEqual(after.context['critical_count'], 0)
        self.assertEqual(after.context['alert_summary'], {'unacknowledged': 1, 'high_critical': 1})
        self.assertEqual(self.page().context['alert_summary'], after.context['alert_summary'])
        with patch('apps.logs.windows.timezone.now', return_value=self.now):
            for path in paths:
                self.assertEqual(self.client.get(path, {'server': self.host}).content, endpoint_bodies[path])
        self.assertContains(after, 'Server filter does not apply to alerts')

    def test_links_preserve_window_status_rule_and_authorized_organization(self):
        self.alert(severity='critical')
        OrganizationMember.objects.create(user=self.user, organization=self.other, role='analyst')
        self.alert(rule=self.foreign_rule, severity='low')
        response = self.page()
        for link in PanelHTML(response).links:
            parts = urlsplit(link)
            self.assertEqual(parts.path, reverse('alerts:alert_history'))
            query = parse_qs(parts.query)
            self.assertEqual(query['hours'], ['24'])
            self.assertEqual(query['acknowledged'], ['no'])
            self.assertNotIn('server', query)
            detail = self.client.get(link)
            self.assertEqual(detail.status_code, 200)
            if 'rule' in query:
                self.assertEqual(detail.context['summary']['total'], 1)
                org = next(iter(query['org']))
                self.assertTrue(all(str(a.organization_id) == org for a in detail.context['page_obj']))
        scoped = PanelHTML(self.page(org=self.org.slug))
        self.assertTrue(all(parse_qs(urlsplit(link).query)['org'] == [str(self.org.pk)] for link in scoped.links))

    def test_alert_summary_escapes_rule_names_and_excludes_details_and_credentials(self):
        self.rule.name = '<img src=x onerror="alert(1)">'
        self.rule.save()
        self.alert(details={'password': 'withheld-marker'}, notifications_sent=[{'webhook_url': 'secret-url-marker'}])
        response = self.page()
        self.assertContains(response, '&lt;img')
        self.assertNotContains(response, self.rule.name)
        self.assertNotContains(response, 'withheld-marker')
        self.assertNotContains(response, 'secret-url-marker')

    def test_csrf_acknowledgment_updates_summary_on_reload_and_repeat_preserves_actor_time(self):
        alert = self.alert(severity='critical')
        csrf = Client(enforce_csrf_checks=True)
        csrf.force_login(self.user)
        csrf.get(self.url, {'org': self.org.slug})
        url = reverse('alerts:acknowledge_alert', args=[alert.pk]) + '?org=' + self.org.slug + '&hours=24'
        self.assertEqual(csrf.get(url).status_code, 405)
        self.assertEqual(csrf.post(url).status_code, 403)
        token = csrf.cookies['csrftoken'].value
        self.assertEqual(csrf.post(url, HTTP_X_CSRFTOKEN=token).status_code, 302)
        alert.refresh_from_db()
        first = (alert.acknowledged_by_id, alert.acknowledged_at, alert.updated_at)
        self.assertEqual(alert.acknowledged_by_id, self.user.pk)
        self.assertEqual(self.page().context['alert_summary'], {'unacknowledged': 0, 'high_critical': 0})
        self.assertEqual(csrf.post(url, HTTP_X_CSRFTOKEN=token).status_code, 302)
        alert.refresh_from_db()
        self.assertEqual((alert.acknowledged_by_id, alert.acknowledged_at, alert.updated_at), first)

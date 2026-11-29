"""Mobile menu presentation, selected organization links and real logout contracts."""
from html.parser import HTMLParser
from urllib.parse import parse_qs, urlsplit

from django.contrib.auth import get_user_model
from django.test import Client, TestCase
from django.urls import reverse
from django.utils import timezone

from apps.organizations.models import Organization, OrganizationMember


class MobileMenu(HTMLParser):
    def __init__(self, response):
        super().__init__()
        self.dialog = None
        self.inside = False
        self.links = {}
        self.anchor = None
        self.forms = []
        self.trigger = None
        self.feed(response.content.decode())

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if attrs.get('id') == 'mobile-nav-toggle': self.trigger = attrs
        if tag == 'dialog' and attrs.get('id') == 'mobile-navigation':
            self.inside = True
            self.dialog = attrs
        if not self.inside: return
        if tag == 'a': self.anchor = [attrs['href'], '']
        if tag == 'form': self.forms.append({'attrs': attrs, 'inputs': {}})
        if tag == 'input' and self.forms:
            self.forms[-1]['inputs'][attrs.get('name')] = attrs.get('value')

    def handle_data(self, text):
        if self.inside and self.anchor is not None: self.anchor[1] += text

    def handle_endtag(self, tag):
        if tag == 'a' and self.anchor is not None:
            self.links[self.anchor[1].strip()] = self.anchor[0]
            self.anchor = None
        if tag == 'dialog': self.inside = False


class MobileNavigationTests(TestCase):
    routes = {
        'Dashboard': 'dashboard:overview', 'Security Logs': 'logs:list',
        'Servers': 'logs:servers_list', 'Inventory': 'dashboard:inventory_overview',
        'Agents': 'org_settings_agents', 'Install Agents': 'dashboard:agents_install',
        'Alert Rules': 'alerts:alert_rules_list', 'Alert History': 'alerts:alert_history',
        'Incidents': 'incidents:list',
        'Integrations': 'alerts:integrations_list', 'Organization Settings': 'org_settings_keys',
    }

    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.create(name='Mobile Aurora', slug='mobile-aurora')
        cls.other = Organization.objects.create(name='Mobile Cobalt', slug='mobile-cobalt')
        cls.users = {}
        for role in ('owner', 'admin', 'analyst', 'readonly'):
            user = get_user_model().objects.create_user(username='mobile-' + role, email=role + '@mobile.example.invalid')
            OrganizationMember.objects.create(user=user, organization=cls.org, role=role)
            cls.users[role] = user

    def page(self, role='readonly', params=None, route='dashboard:overview'):
        self.client.force_login(self.users[role])
        response = self.client.get(reverse(route), params or {})
        self.assertEqual(response.status_code, 200)
        menu = MobileMenu(response)
        self.assertIsNotNone(menu.dialog, 'Authenticated pages need a mobile navigation drawer.')
        return response, menu

    def test_authenticated_menu_has_accessible_control_local_assets_and_every_existing_destination(self):
        response, menu = self.page()
        self.assertIsNotNone(menu.dialog, 'The hidden desktop links need an authenticated mobile alternative.')
        self.assertEqual(menu.dialog['aria-labelledby'], 'mobile-navigation-title')
        self.assertEqual(menu.dialog['aria-modal'], 'true')
        self.assertEqual(menu.trigger['type'], 'button')
        self.assertEqual(menu.trigger['aria-controls'], 'mobile-navigation')
        self.assertEqual(menu.trigger['aria-expanded'], 'false')
        self.assertEqual(set(menu.links), set(self.routes))
        for label, name in self.routes.items():
            self.assertEqual(menu.links[label], reverse(name))
        self.assertContains(response, '/static/css/mobile-navigation.css')
        self.assertContains(response, '/static/js/mobile-navigation.js')

    def test_all_ordinary_roles_keep_the_same_read_navigation_and_no_superuser_links(self):
        for role in self.users:
            with self.subTest(role=role):
                _, menu = self.page(role)
                self.assertEqual(set(menu.links), set(self.routes))
                self.assertNotIn('Django Admin', menu.links)

    def test_superuser_links_follow_existing_superuser_visibility_not_staff_flag(self):
        for superuser, staff in ((True, True), (False, True)):
            self.users['readonly'].is_superuser = superuser
            self.users['readonly'].is_staff = staff
            self.users['readonly'].save(update_fields=['is_superuser', 'is_staff'])
            _, menu = self.page()
            for label, name in [('Join Requests', 'super_join_requests'), ('Tenants', 'super_tenants'), ('Django Admin', 'admin:index')]:
                if superuser: self.assertEqual(menu.links[label], reverse(name))
                else: self.assertNotIn(label, menu.links)

    def test_selected_org_uses_UUID_for_security_and_slug_for_settings(self):
        for selection in (str(self.org.pk), self.org.slug):
            with self.subTest(selection=selection):
                _, menu = self.page(params={'org': selection})
                for label in self.routes:
                    query = parse_qs(urlsplit(menu.links[label]).query)
                    expected = self.org.slug if label in ('Agents', 'Organization Settings') else str(self.org.pk)
                    self.assertEqual(query.get('org'), [expected], label)
                self.assertEqual(self.client.get(menu.links['Organization Settings']).status_code, 200)
                response = self.client.get(menu.links['Security Logs'])
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.context['current_org'], str(self.org.pk))

    def test_context_survives_settings_servers_and_alert_navigation_without_changing_scopes(self):
        for route in ('org_settings_keys', 'logs:servers_list', 'alerts:alert_history'):
            _, menu = self.page(params={'org': self.org.slug}, route=route)
            self.assertEqual(parse_qs(urlsplit(menu.links['Inventory']).query)['org'], [str(self.org.pk)])

    def test_multiple_membership_superuser_can_keep_each_explicit_authorized_context(self):
        user = self.users['readonly']; user.is_superuser = True; user.save(update_fields=['is_superuser'])
        OrganizationMember.objects.create(user=user, organization=self.other, role='readonly')
        for org in (self.org, self.other):
            _, menu = self.page(params={'org': str(org.pk)})
            response = self.client.get(menu.links['Dashboard'])
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.context['current_org'], str(org.pk))
            self.assertEqual(parse_qs(urlsplit(menu.links['Agents']).query)['org'], [org.slug])
        self.assertEqual(self.client.get(reverse('dashboard:overview')).status_code, 403)

    def test_invalid_foreign_duplicate_or_revoked_context_is_never_echoed_into_links(self):
        for selection in (str(self.other.pk), self.other.slug, '<script>bad</script>', [str(self.org.pk), str(self.other.pk)]):
            _, menu = self.page(params={'org': selection}, route='landing')
            self.assertTrue(menu.links)
            self.assertTrue(all(not urlsplit(url).query for url in menu.links.values()))
        membership = OrganizationMember.objects.get(user=self.users['readonly'], organization=self.org)
        for changes in ({'is_active': False}, {'is_active': True, 'deleted_at': timezone.now()}):
            OrganizationMember.all_objects.filter(pk=membership.pk).update(**changes)
            _, menu = self.page(params={'org': str(self.org.pk)}, route='landing')
            self.assertTrue(all(not urlsplit(url).query for url in menu.links.values()))

    def test_uuid_context_takes_precedence_over_another_memberships_slug(self):
        self.other.slug = str(self.org.pk); self.other.save(update_fields=['slug'])
        OrganizationMember.objects.create(user=self.users['readonly'], organization=self.other, role='readonly')
        _, menu = self.page(params={'org': str(self.org.pk)})
        self.assertEqual(parse_qs(urlsplit(menu.links['Organization Settings']).query)['org'], [self.org.slug])

    def test_anonymous_pages_do_not_load_application_drawer_assets(self):
        response = self.client.get(reverse('landing'))
        self.assertIsNone(MobileMenu(response).dialog)
        self.assertNotContains(response, 'mobile-navigation.css')
        self.assertNotContains(response, 'mobile-navigation.js')

    def test_mobile_logout_is_post_only_with_real_CSRF_and_session_termination(self):
        browser = Client(enforce_csrf_checks=True)
        browser.force_login(self.users['readonly'])
        menu = MobileMenu(browser.get(reverse('dashboard:overview')))
        self.assertEqual(len(menu.forms), 1)
        form = menu.forms[0]
        self.assertEqual(form['attrs']['method'], 'post')
        self.assertEqual(form['attrs']['action'], reverse('account_logout'))
        token = form['inputs']['csrfmiddlewaretoken']
        browser.get(reverse('account_logout'))
        self.assertEqual(browser.get(reverse('dashboard:overview')).status_code, 200)
        self.assertEqual(browser.post(reverse('account_logout')).status_code, 403)
        response = browser.post(reverse('account_logout'), {'csrfmiddlewaretoken': token})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(browser.get(reverse('dashboard:overview')).status_code, 302)

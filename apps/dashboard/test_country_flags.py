"""Offline country flag presentation and tenant-scope regressions; synthetic fixtures only."""
from datetime import timedelta
from html.parser import HTMLParser
from urllib.parse import parse_qs, urlsplit

from django.templatetags.static import static
from django.urls import reverse
from django.utils import timezone

from apps.dashboard.test_overview_ux import DashboardUXFixture


class FlagMarkup(HTMLParser):
    def __init__(self):
        super().__init__()
        self.slots = []
        self.links = {}
        self.anchor = None

    def handle_starttag(self, tag, attributes):
        attributes = dict(attributes)
        if 'flag-slot' in attributes.get('class', '').split():
            self.slots.append(attributes)
        if tag == 'a':
            self.anchor = [attributes.get('href'), '']

    def handle_data(self, data):
        if self.anchor is not None:
            self.anchor[1] += data

    def handle_endtag(self, tag):
        if tag == 'a' and self.anchor is not None:
            self.links[self.anchor[1].strip()] = self.anchor[0]
            self.anchor = None


def markup(response):
    parser = FlagMarkup()
    parser.feed(response.content.decode())
    return parser


class ExistingFlagContracts(DashboardUXFixture):
    def setUp(self):
        super().setUp()
        now = timezone.now()
        for index in range(55):
            self.event(timestamp=now - timedelta(seconds=index),
                       country_code='SE' if index % 2 else 'NO',
                       country_name='Sweden' if index % 2 else 'Norway',
                       action='deny' if index % 3 == 0 else 'allow')
        self.event(organization=self.other_org, country_code='JP', country_name='FOREIGN FLAG FIXTURE')
        self.params = {'org': str(self.org.pk), 'server': self.host, 'hours': 24}

    def assert_flags(self, response):
        self.assertEqual(response.status_code, 200)
        expected = [log.country_code for log in response.context['page_obj'] if log.geo_enriched]
        self.assertEqual([row['data-cc'] for row in markup(response).slots], expected)
        self.assertNotContains(response, 'FOREIGN FLAG FIXTURE')
        self.assertNotContains(response, 'data-cc="JP"')
        self.assertNotContains(response, 'flagcdn')

    def test_initial_log_page_keeps_local_flags_and_tenant_scope(self):
        response = self.client.get(reverse('logs:list'), self.params)
        self.assert_flags(response)
        self.assertEqual(len(markup(response).slots), 50)
        self.assertContains(response, static('js/flags.js'))
        self.assertContains(response, static('css/country-flags.css'))
        self.assertContains(response, static('vendor/flag-icons/7.3.2/countries.svg'))

    def test_following_actual_next_link_preserves_flags_and_encoded_filters(self):
        first = self.client.get(reverse('logs:list'), self.params)
        href = markup(first).links['Next']
        query = parse_qs(urlsplit(href).query)
        self.assertEqual(query['org'], [str(self.org.pk)])
        self.assertEqual(query['server'], [self.host])
        self.assertEqual(query['hours'], ['24'])
        second = self.client.get(reverse('logs:list') + href)
        self.assert_flags(second)
        self.assertEqual(len(markup(second).slots), 5)

    def test_filtered_htmx_response_keeps_flag_slots_without_disclosing_foreign_events(self):
        response = self.client.get(reverse('logs:list'), {**self.params, 'action': 'deny'}, HTTP_HX_REQUEST='true')
        self.assert_flags(response)
        self.assertEqual(len(markup(response).slots), 19)
        self.assertTrue(all(log.action == 'deny' for log in response.context['page_obj']))

    def test_unauthorized_org_is_forbidden_for_full_and_htmx_requests(self):
        for headers in ({}, {'HTTP_HX_REQUEST': 'true'}):
            response = self.client.get(reverse('logs:list'), {'org': str(self.other_org.pk)}, **headers)
            self.assertEqual(response.status_code, 403)
            self.assertNotContains(response, 'FOREIGN FLAG FIXTURE', status_code=403)

    def test_unenriched_logs_do_not_gain_a_country_flag(self):
        self.event(country_code='DE', geo_enriched=False, timestamp=timezone.now())
        response = self.client.get(reverse('logs:list'), self.params)
        self.assert_flags(response)
        self.assertNotContains(response, 'data-cc="DE"')


class RecentEventFlagContracts(DashboardUXFixture):
    def test_geographic_panel_does_not_assign_a_country_to_a_non_ascii_code(self):
        self.event(country_code='ſe', country_name='Synthetic unknown', latitude=0, longitude=0)
        data = self.client.get(reverse('dashboard:geographic_data')).json()
        for key in ('markers', 'top_countries'):
            self.assertEqual([(item['country_code'], item['count']) for item in data[key]], [('', 1)])

    def test_recent_geolocated_event_has_shared_flag_slot(self):
        self.event(country_code='SE', country_name='Sweden')
        response = self.client.get(reverse('dashboard:recent_logs_partial'), {'org': str(self.org.pk)})
        self.assertContains(response, 'class="dashboard-event"')
        self.assertEqual([row['data-cc'] for row in markup(response).slots], ['SE'],
                         'Geolocated recent events must expose the shared flag slot.')

    def test_recent_country_name_is_escaped_and_raw_code_preserved(self):
        log = self.event(country_code='se', country_name='Sweden <img src=x onerror=alert(1)>')
        response = self.client.get(reverse('dashboard:recent_logs_partial'))
        self.assertEqual([row['data-cc'] for row in markup(response).slots], ['se'])
        self.assertContains(response, 'Sweden &lt;img')
        self.assertNotContains(response, '<img src=x')
        log.refresh_from_db()
        self.assertEqual(log.country_code, 'se')

    def test_missing_geography_uses_an_unassigned_slot_without_inventing_a_country(self):
        self.event(geo_enriched=False, country_code='SE', country_name='Sweden')
        response = self.client.get(reverse('dashboard:recent_logs_partial'))
        self.assertEqual([row['data-cc'] for row in markup(response).slots], [''])
        self.assertNotContains(response, 'Sweden')

    def test_coordinates_are_geographic_information_even_when_enrichment_flag_is_false(self):
        self.event(geo_enriched=False, country_code='SE', country_name='Sweden', latitude=0, longitude=0)
        response = self.client.get(reverse('dashboard:recent_logs_partial'))
        self.assertEqual([row['data-cc'] for row in markup(response).slots], ['SE'])
        self.assertContains(response, 'Sweden')

    def test_new_live_htmx_fragment_keeps_flags_eight_event_limit_and_tenant_scope(self):
        for _ in range(9):
            self.event(country_code='SE', country_name='Sweden')
        first = self.client.get(reverse('dashboard:recent_logs_partial'))
        self.assertEqual([row['data-cc'] for row in markup(first).slots], ['SE'] * 8)
        self.event(country_code='NO', country_name='Norway', timestamp=timezone.now())
        self.event(organization=self.other_org, country_code='JP', country_name='FOREIGN RECENT COUNTRY')
        second = self.client.get(reverse('dashboard:recent_logs_partial'), HTTP_HX_REQUEST='true')
        self.assertEqual([row['data-cc'] for row in markup(second).slots], ['NO'] + ['SE'] * 7)
        self.assertNotContains(second, 'FOREIGN RECENT COUNTRY')
        self.assertNotContains(second, 'data-cc="JP"')

    def test_empty_recent_fragment_keeps_the_existing_empty_state(self):
        response = self.client.get(reverse('dashboard:recent_logs_partial'))
        self.assertEqual(markup(response).slots, [])
        self.assertContains(response, 'No events recorded for this scope.')

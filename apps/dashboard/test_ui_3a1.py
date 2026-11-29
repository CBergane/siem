"""Synthetic rendering/security contracts for frontend-only UI-3A.1 changes."""
from html.parser import HTMLParser

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from apps.organizations.models import APIKey, Organization, OrganizationMember


class TableStructure(HTMLParser):
    def __init__(self):
        super().__init__()
        self.in_table = False
        self.headers = []
        self.rows = []
        self.current = None
        self.scroll_regions = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if attrs.get("role") == "region" and attrs.get("tabindex") == "0":
            self.scroll_regions.append(attrs)
        if tag == "table":
            self.in_table = True
            self.table_attrs = attrs
        if self.in_table and tag == "tr":
            self.current = []
        if self.in_table and tag in ("td", "th"):
            self.current.append((tag, attrs))
            if tag == "th":
                self.headers.append(attrs)

    def handle_endtag(self, tag):
        if tag == "tr" and self.in_table:
            self.rows.append(self.current)
        if tag == "table":
            self.in_table = False


class APIKeysPresentationTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.create(name="Synthetic UI Keys", slug="ui-keys")
        cls.other = Organization.objects.create(name="Foreign UI Keys", slug="foreign-ui-keys")
        cls.users = {}
        for role in ("owner", "admin", "analyst", "readonly"):
            user = get_user_model().objects.create_user(username="ui-keys-" + role, email=role + "@ui-keys.example.invalid")
            OrganizationMember.objects.create(user=user, organization=cls.org, role=role)
            cls.users[role] = user
        cls.plain = "frc_ui31a_synthetic_plaintext_never_in_table"
        cls.key = APIKey(organization=cls.org, name="Synthetic <script>key</script>", total_requests=1234)
        cls.key.encrypt_key(cls.plain)
        cls.key.save()
        cls.inactive = APIKey(organization=cls.org, name="Inactive fixture", is_active=False)
        cls.inactive.encrypt_key("frc_ui31b_synthetic_plaintext")
        cls.inactive.save()
        cls.foreign = APIKey(organization=cls.other, name="FOREIGN KEY MUST STAY HIDDEN")
        cls.foreign.encrypt_key("frc_ui31c_foreign_synthetic_plaintext")
        cls.foreign.save()

    def page(self, role="admin"):
        self.client.force_login(self.users[role])
        return self.client.get(reverse("org_settings_keys"), {"org": self.org.slug})

    def test_table_has_one_native_seven_column_grid_and_accessible_scroll_region(self):
        response = self.page()
        parsed = TableStructure()
        parsed.feed(response.content.decode())
        self.assertEqual(response.status_code, 200)
        self.assertIn("siem-table", parsed.table_attrs["class"])
        self.assertEqual(len(parsed.headers), 7)
        self.assertTrue(all(header.get("scope") == "col" for header in parsed.headers))
        self.assertEqual([len(row) for row in parsed.rows], [7, 7, 7])
        self.assertTrue(parsed.scroll_regions)
        self.assertTrue(all("flex" not in cell.get("class", "").split() for row in parsed.rows for _, cell in row))
        self.assertContains(response, "siem-ui.css")
        self.assertContains(response, "siem-table-actions")

    def test_status_dates_and_prefixes_are_readable_without_plaintext_or_ciphertext(self):
        response = self.page()
        self.assertContains(response, ">Active</span>")
        self.assertContains(response, ">Inactive</span>")
        self.assertContains(response, "Never used")
        self.assertContains(response, 'datetime="')
        self.assertNotContains(response, ">True<")
        self.assertNotContains(response, ">False<")
        self.assertContains(response, self.key.key_prefix)
        self.assertNotContains(response, self.plain)
        self.assertNotContains(response, self.key.key_hash)
        self.assertContains(response, "&lt;script&gt;key&lt;/script&gt;")
        self.assertNotContains(response, "FOREIGN KEY MUST STAY HIDDEN")

    def test_management_forms_keep_existing_role_checks_and_csrf(self):
        for role in self.users:
            with self.subTest(role=role):
                response = self.page(role)
                self.assertEqual(b'name="action" value="create"' in response.content, role in ("owner", "admin"))
                self.assertEqual(b'name="action" value="toggle"' in response.content, role in ("owner", "admin"))
                if role in ("owner", "admin"):
                    self.assertContains(response, 'name="csrfmiddlewaretoken"')
                    self.assertContains(response, "Deactivate")
                    self.assertContains(response, "Activate")
                else:
                    self.assertContains(response, "View only")
        self.client.force_login(self.users["admin"])
        response = self.client.get(reverse("org_settings_keys"), {"org": self.other.slug})
        self.assertEqual(response.status_code, 403)

    def test_authorized_one_time_key_display_is_preserved_outside_the_listing(self):
        self.client.force_login(self.users["admin"])
        session = self.client.session
        session["created_api_key"] = {"org": self.org.slug, "key": self.plain}
        session.save()
        response = self.client.get(reverse("org_settings_keys"), {"org": self.org.slug})
        self.assertContains(response, self.plain)
        table = response.content.split(b"<table", 1)[1].split(b"</table>", 1)[0]
        self.assertNotIn(self.plain.encode(), table)
        self.assertNotContains(self.client.get(reverse("org_settings_keys"), {"org": self.org.slug}), self.plain)

    def test_empty_table_keeps_the_seven_column_structure(self):
        APIKey.objects.filter(organization=self.org).delete()
        response = self.page("readonly")
        self.assertContains(response, 'colspan="7"')
        self.assertContains(response, "No API keys yet")


class DashboardLayoutContracts(TestCase):
    def test_new_layout_keeps_local_assets_context_and_existing_data_contracts(self):
        user = get_user_model().objects.create_user(username="ui-layout", email="layout@example.invalid")
        org = Organization.objects.create(name="Synthetic layout", slug="ui-layout")
        OrganizationMember.objects.create(user=user, organization=org, role="readonly")
        self.client.force_login(user)
        response = self.client.get(reverse("dashboard:overview"), {"org": str(org.pk)})
        for value in ("siem-ui.css", 'class="dashboard-main-column"', 'class="dashboard-sidebar"',
                      'id="map-legend"', 'id="allCountryCounts"', 'id="source-single"', 'id="action-single"'):
            self.assertContains(response, value)
        self.assertContains(response, 'data-org="' + str(org.pk) + '"')
        self.assertContains(response, 'hx-include="#dashboard-scope, #dashboard-org"', count=2)
        self.assertContains(response, "not threat severity")
        self.assertNotContains(response, "marker size")
        self.assertEqual(response.context["total_logs"], 0)
        self.assertEqual(self.client.get(reverse("dashboard:overview"), {"org": "foreign"}).status_code, 403)

"""Approved membership scope and UTC counting regressions; synthetic fixtures only."""
from datetime import datetime, timedelta, timezone as dt_timezone
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.db import transaction
from django.test import TestCase
from django.urls import reverse

from apps.logs.models import InventorySnapshot, SecurityLog, ServerAlias
from apps.organizations.models import Organization, OrganizationMember
from apps.dashboard.test_overview_ux import DashboardUXFixture


class ExistingTenantScopeTests(TestCase):
    now = datetime(2026, 10, 26, 12, tzinfo=dt_timezone.utc)
    roles = ("owner", "admin", "analyst", "readonly")

    @classmethod
    def setUpTestData(cls):
        User = get_user_model()
        cls.organizations = []
        cls.members = {}
        for index, slug in enumerate(("backend-aurora", "backend-cobalt")):
            org = Organization.objects.create(name=slug, slug=slug)
            cls.organizations.append(org)
            for role in cls.roles:
                user = User.objects.create_user(username=f"{slug}-{role}", email=f"{slug}-{role}@example.invalid")
                OrganizationMember.objects.create(user=user, organization=org, role=role)
                cls.members[(index, role)] = user
            ServerAlias.objects.create(organization=org, original_hostname=slug + ".example.invalid",
                                       display_name=slug + " server", created_by=cls.members[(index, "owner")])
            inventory = InventorySnapshot.objects.create(organization=org, source_host=slug + ".example.invalid",
                                                          timestamp=cls.now, payload={"os": slug})
            InventorySnapshot.objects.filter(pk=inventory.pk).update(created_at=cls.now)
            for _ in range(index + 1):
                SecurityLog.objects.create(
                    organization=org, source_host=slug + ".example.invalid",
                    timestamp=cls.now - timedelta(minutes=5), src_ip=f"192.0.2.{index + 1}",
                    source_type=("nginx", "haproxy")[index], action=("allow", "deny")[index],
                    severity=("low", "high")[index], raw_log="Synthetic backend scope fixture",
                    metadata={"synthetic": True}, geo_enriched=True,
                    country_code=("SE", "US")[index], country_name=("Sweden", "United States")[index],
                    latitude=(59.33, 38.0)[index], longitude=(18.07, -97.0)[index], isp=slug + " provider",
                )
        cls.operator = User.objects.create_superuser(username="backend-operator", email="backend-operator@example.invalid")

    def setUp(self):
        self.clock = patch("apps.dashboard.views.timezone.now", return_value=self.now)
        self.clock.start()
        self.addCleanup(self.clock.stop)

    def get(self, name, **params):
        if getattr(self, "context_org", None) is not None:
            params.setdefault("org", self.context_org)
        response = self.client.get(reverse(name), params)
        self.assertEqual(response.status_code, 200, name)
        return response

    def assert_scope(self, dashboard_orgs, event_list_orgs, server=""):
        """Check actual records, filter options and aggregate totals, not only status codes."""
        ids = {org.pk for org in dashboard_orgs}
        logs = SecurityLog.objects.filter(organization_id__in=ids)
        if server:
            logs = logs.filter(source_host=server)
        count = logs.count()
        overview = self.get("dashboard:overview", server=server)
        self.assertEqual(overview.context["total_logs"], count)
        self.assertEqual({alias.organization_id for alias in overview.context["servers"]}, ids)
        recent = self.get("dashboard:recent_logs_partial", server=server)
        self.assertEqual({log.pk for log in recent.context["recent_logs"]}, set(logs.values_list("pk", flat=True)))
        self.assertEqual(self.get("dashboard:stats_partial", server=server).context["total_logs"], count)
        self.assertEqual(sum(self.get("dashboard:timeline_data", server=server).json()["total"]), count)
        geography = self.get("dashboard:geographic_data", server=server).json()
        self.assertEqual(geography["total_attacks"], count)
        self.assertEqual({row["country_code"] for row in geography["markers"]}, set(logs.values_list("country_code", flat=True)))
        providers = self.get("dashboard:isp_stats_data", server=server).json()
        self.assertEqual(providers["total_with_isp"], count)
        self.assertEqual({row["isp"] for row in providers["top_isps"]}, set(logs.values_list("isp", flat=True)))
        inventory = self.get("dashboard:inventory_overview", server=server)
        self.assertEqual({item["snapshot"].organization_id for item in inventory.context["inventory_items"]},
                         set(logs.values_list("organization_id", flat=True)))

        allowed_ids = {org.pk for org in event_list_orgs}
        expected = SecurityLog.objects.filter(organization_id__in=allowed_ids)
        if server:
            expected = expected.filter(source_host=server)
        events = self.get("logs:list", server=server)
        self.assertEqual(events.context["total_count"], expected.count())
        self.assertEqual({log.pk for log in events.context["page_obj"]}, set(expected.values_list("pk", flat=True)))
        self.assertEqual({alias.organization_id for alias in events.context["servers"]}, allowed_ids)
        all_allowed = SecurityLog.objects.filter(organization_id__in=allowed_ids)
        self.assertEqual(set(events.context["sources"]), set(all_allowed.values_list("source_type", flat=True)))
        self.assertEqual(set(events.context["actions"]), set(all_allowed.values_list("action", flat=True)))

    def test_each_ordinary_role_is_scoped_to_its_own_organization(self):
        for (index, role), user in self.members.items():
            with self.subTest(organization=index, role=role):
                self.client.force_login(user)
                own, other = self.organizations[index], self.organizations[1 - index]
                self.assert_scope([own], [own])
                self.assert_scope([own], [own], server=own.slug + ".example.invalid")
                self.get("dashboard:agents_install")
                self.assertNotContains(self.get("dashboard:overview"), other.slug)
                self.assertNotContains(self.get("logs:list"), other.slug)

    def test_foreign_server_filter_never_grants_an_ordinary_role_access(self):
        for (index, role), user in self.members.items():
            with self.subTest(organization=index, role=role):
                self.client.force_login(user)
                own, other = self.organizations[index], self.organizations[1 - index]
                foreign_host = other.slug + ".example.invalid"
                # Dashboard falls back to authorized servers; event list keeps the filter and returns no rows.
                for name in ("overview", "recent_logs_partial", "stats_partial", "inventory_overview",
                             "timeline_data", "geographic_data", "isp_stats_data"):
                    response = self.get("dashboard:" + name, server=foreign_host)
                    self.assertNotContains(response, other.slug)
                    if name in ("overview", "stats_partial"):
                        self.assertEqual(response.context["total_logs"], index + 1)
                    elif name == "recent_logs_partial":
                        self.assertEqual({log.organization_id for log in response.context["recent_logs"]}, {own.pk})
                    elif name == "inventory_overview":
                        self.assertEqual({item["snapshot"].organization_id for item in response.context["inventory_items"]}, {own.pk})
                    elif name == "timeline_data":
                        self.assertEqual(sum(response.json()["total"]), index + 1)
                    else:
                        field = "total_attacks" if name == "geographic_data" else "total_with_isp"
                        self.assertEqual(response.json()[field], index + 1)
                self.assertEqual(self.get("logs:list", server=foreign_host).context["total_count"], 0)

    def test_staff_flag_does_not_grant_ordinary_roles_global_scope(self):
        for (index, role), user in self.members.items():
            with self.subTest(organization=index, role=role):
                user.is_staff = True
                user.save(update_fields=["is_staff"])
                self.client.force_login(user)
                self.assert_scope([self.organizations[index]], [self.organizations[index]])

    def test_inactive_and_deleted_memberships_do_not_expand_ordinary_roles(self):
        for (index, role), user in self.members.items():
            own, other = self.organizations[index], self.organizations[1 - index]
            foreign = OrganizationMember.objects.create(user=user, organization=other, role="owner", is_active=False)
            self.client.force_login(user)
            with self.subTest(organization=index, role=role, membership="inactive"):
                self.assert_scope([own], [own])
            foreign.is_active = True
            foreign.deleted_at = self.now
            foreign.save(update_fields=["is_active", "deleted_at"])
            with self.subTest(organization=index, role=role, membership="deleted"):
                self.assert_scope([own], [own])

    def test_no_membership_grants_no_tenant_data(self):
        user = get_user_model().objects.create_user(username="backend-outsider", email="backend-outsider@example.invalid")
        self.client.force_login(user)
        self.assert_scope([], [])
        self.assertEqual(self.client.get(reverse("dashboard:agents_install")).status_code, 403)

    def test_superuser_without_membership_has_no_tenant_data(self):
        self.client.force_login(self.operator)
        self.assert_scope([], [])
        self.assertEqual(self.client.get(reverse("dashboard:agents_install")).status_code, 403)

    def test_superuser_with_one_membership_cannot_read_the_other_organization(self):
        self.client.force_login(self.operator)
        for own in self.organizations:
            with self.subTest(membership=own.slug):
                membership = OrganizationMember.objects.create(user=self.operator, organization=own, role="readonly")
                self.assert_scope([own], [own])
                other = next(org for org in self.organizations if org != own)
                self.assertNotContains(self.get("dashboard:overview"), other.slug)
                foreign = {"server": other.slug + ".example.invalid"}
                self.assertEqual(self.get("dashboard:stats_partial", **foreign).context["total_logs"],
                                 SecurityLog.objects.filter(organization=own).count())
                self.assertEqual(self.get("logs:list", **foreign).context["total_count"], 0)
                membership.delete(hard=True)

    def test_superuser_inactive_deleted_and_revoked_memberships_grant_no_access(self):
        self.client.force_login(self.operator)
        membership = OrganizationMember.objects.create(user=self.operator, organization=self.organizations[0],
                                                       role="owner", is_active=False)
        self.assert_scope([], [])
        membership.is_active = True
        membership.deleted_at = self.now
        membership.save(update_fields=["is_active", "deleted_at"])
        self.assert_scope([], [])
        membership.delete(hard=True)
        self.assert_scope([], [])

    def test_superuser_with_two_memberships_requires_and_preserves_an_authorized_context(self):
        self.client.force_login(self.operator)
        for org in self.organizations:
            OrganizationMember.objects.create(user=self.operator, organization=org, role="readonly")
        routes = ["dashboard:" + name for name in ("overview", "agents_install", "inventory_overview",
                  "recent_logs_partial", "stats_partial", "timeline_data", "geographic_data", "isp_stats_data")]
        for name in routes + ["logs:list"]:
            with self.subTest(endpoint=name, context="missing"):
                self.assertEqual(self.client.get(reverse(name)).status_code, 403)
        for org in self.organizations:
            with self.subTest(context=org.slug):
                self.context_org = str(org.pk)
                self.assert_scope([org], [org])
                overview = self.get("dashboard:overview")
                self.assertContains(overview, 'data-org="' + str(org.pk) + '"')
                self.assertContains(overview, 'name="org" value="' + str(org.pk) + '"')
                self.assertEqual(self.get("logs:list", org=org.slug).context["total_count"],
                                 SecurityLog.objects.filter(organization=org).count())
        # No cookie/session value can turn an omitted request context into a cross-tenant read.
        session = self.client.session
        session["org"] = str(self.organizations[0].pk)
        session.save()
        self.assertEqual(self.client.get(reverse("dashboard:overview")).status_code, 403)

    def test_unauthorized_org_ids_slugs_and_duplicate_selection_are_denied_for_every_role(self):
        subjects = [(user, self.organizations[index], self.organizations[1 - index])
                    for (index, _), user in self.members.items()]
        OrganizationMember.objects.create(user=self.operator, organization=self.organizations[0], role="readonly")
        subjects.append((self.operator, *self.organizations))
        routes = ["dashboard:" + name for name in ("overview", "agents_install", "inventory_overview",
                  "recent_logs_partial", "stats_partial", "timeline_data", "geographic_data", "isp_stats_data")]
        for user, own, other in subjects:
            self.client.force_login(user)
            for selection in (str(other.pk), other.slug, "not-an-authorized-org", "", [str(own.pk), str(other.pk)]):
                for name in routes + ["logs:list"]:
                    with self.subTest(user=user.username, selection=selection, endpoint=name):
                        self.assertEqual(self.client.get(reverse(name), {"org": selection}).status_code, 403)
            for field in ("organization", "organization_id", "org_id"):
                response = self.get("dashboard:overview", **{field: str(other.pk)})
                self.assertNotContains(response, other.slug)

    def test_revoking_a_selected_membership_does_not_fall_back_to_another_org(self):
        subjects = [self.operator, *self.members.values()]
        for user in subjects:
            for org in self.organizations:
                OrganizationMember.objects.get_or_create(user=user, organization=org, defaults={"role": "readonly"})
            self.client.force_login(user)
            selected = self.organizations[0]
            member = OrganizationMember.objects.get(user=user, organization=selected)
            for state in ("inactive", "deleted", "revoked"):
                with self.subTest(user=user.username, state=state):
                    member.is_active = state != "inactive"
                    member.deleted_at = self.now if state == "deleted" else None
                    member.save(update_fields=["is_active", "deleted_at"])
                    if state == "revoked":
                        member.delete(hard=True)
                    for name in ("dashboard:overview", "dashboard:stats_partial", "dashboard:timeline_data", "logs:list"):
                        self.assertEqual(self.client.get(reverse(name), {"org": str(selected.pk)}).status_code, 403)

    def test_ordinary_multiple_membership_reads_remain_available_and_can_be_narrowed(self):
        user = self.members[(0, "readonly")]
        OrganizationMember.objects.create(user=user, organization=self.organizations[1], role="readonly")
        self.client.force_login(user)
        self.assert_scope(self.organizations, self.organizations)
        for org in self.organizations:
            self.context_org = str(org.pk)
            self.assert_scope([org], [org])

    def test_selected_context_survives_navigation_and_inventory_windows(self):
        from html.parser import HTMLParser
        from urllib.parse import parse_qs, urljoin, urlsplit

        self.client.force_login(self.operator)
        for org in self.organizations:
            OrganizationMember.objects.create(user=self.operator, organization=org, role="readonly")
        for org in self.organizations:
            for name in ("dashboard:overview", "dashboard:inventory_overview", "dashboard:agents_install", "logs:list"):
                with self.subTest(organization=org.slug, endpoint=name):
                    route = reverse(name)
                    response = self.client.get(route, {"org": str(org.pk)})
                    self.assertEqual(response.status_code, 200)
                    links = []

                    class Links(HTMLParser):
                        def handle_starttag(self, tag, attrs):
                            values = dict(attrs)
                            if tag == "a" and "href" in values:
                                link = urljoin(route, values["href"])
                                if link.startswith("/dashboard/") or link.startswith("/logs/?") or link == "/logs/":
                                    links.append(link)

                    Links().feed(response.content.decode())
                    self.assertGreaterEqual(len(links), 4)
                    for link in links:
                        self.assertEqual(parse_qs(urlsplit(link).query).get("org"), [str(org.pk)], link)
                        self.assertEqual(self.client.get(link).status_code, 200, link)

    def test_exact_org_uuid_takes_precedence_over_another_authorized_org_slug(self):
        self.client.force_login(self.operator)
        first, second = self.organizations
        first.slug, second.slug = str(second.pk), str(first.pk)
        for org in self.organizations:
            org.save(update_fields=["slug"])
            OrganizationMember.objects.create(user=self.operator, organization=org, role="readonly")
        for org in self.organizations:
            with self.subTest(organization_id=org.pk):
                self.context_org = str(org.pk)
                self.assert_scope([org], [org])

    def test_anonymous_requests_require_login(self):
        for name in ("overview", "agents_install", "inventory_overview", "recent_logs_partial", "stats_partial",
                     "timeline_data", "geographic_data", "isp_stats_data"):
            with self.subTest(endpoint=name):
                self.assertEqual(self.client.get(reverse("dashboard:" + name)).status_code, 302)
        self.assertEqual(self.client.get(reverse("logs:list")).status_code, 302)


class DashboardCountingTests(DashboardUXFixture):
    now = datetime(2026, 10, 26, 12, 7, 23, 123456, tzinfo=dt_timezone.utc)

    def setUp(self):
        super().setUp()
        clock = patch("apps.dashboard.views.timezone.now", return_value=self.now)
        clock.start()
        self.addCleanup(clock.stop)

    def complete_event(self, **overrides):
        values = dict(country_code="SE", country_name="Sweden", latitude=59.33, longitude=18.07,
                      isp="Synthetic Network", severity="high", action="deny")
        values.update(overrides)
        return self.event(**values)

    def assert_counts(self, expected, hours=24):
        params = {"server": self.host, "hours": hours}
        timeline = self.client.get(reverse("dashboard:timeline_data"), params).json()
        self.assertEqual(sum(timeline["total"]), expected)
        self.assertEqual(sum(sum(values) for values in timeline["by_severity"].values()), expected)
        geographic = self.client.get(reverse("dashboard:geographic_data"), params).json()
        self.assertEqual(sum(marker["count"] for marker in geographic["markers"]), expected)
        self.assertEqual(geographic["total_attacks"], expected)
        self.assertEqual(self.client.get(reverse("dashboard:isp_stats_data"), params).json()["total_with_isp"], expected)
        events = self.client.get(reverse("logs:list"), params)
        self.assertEqual(events.context["total_count"], expected)
        if hours == 24:
            overview = self.client.get(reverse("dashboard:overview"), params)
            stats = self.client.get(reverse("dashboard:stats_partial"), params)
            self.assertEqual(overview.context["total_logs"], expected)
            self.assertEqual(stats.context["total_logs"], expected)
            self.assertEqual(sum(row["count"] for row in overview.context["action_stats"]), expected)
            self.assertEqual(sum(row["count"] for row in overview.context["severity_stats"]), expected)

    def test_all_selected_windows_include_both_boundaries_and_exclude_future_data(self):
        for hours in (1, 6, 24, 72, 168):
            with self.subTest(hours=hours), transaction.atomic():
                start = self.now - timedelta(hours=hours)
                offsets = (start - timedelta(microseconds=1), start, start + timedelta(microseconds=1),
                           self.now, self.now + timedelta(microseconds=1), self.now + timedelta(days=1))
                rows = [self.complete_event(timestamp=value) for value in offsets]
                self.assert_counts(3, hours)
                self.assertEqual(list(SecurityLog.objects.order_by("timestamp").values_list("timestamp", flat=True)), list(offsets))
                for row in rows:
                    row.delete(hard=True)

    def test_utc_offsets_and_daylight_saving_do_not_drop_or_duplicate_events(self):
        for reference in (self.now.astimezone(dt_timezone(timedelta(hours=5, minutes=30))),
                          datetime(2026, 10, 25, 3, 15, tzinfo=dt_timezone.utc),
                          datetime(2026, 3, 29, 3, 15, tzinfo=dt_timezone.utc)):
            with self.subTest(reference=reference), transaction.atomic(), patch("apps.dashboard.views.timezone.now", return_value=reference):
                rows = [self.complete_event(timestamp=reference - timedelta(hours=offset)) for offset in (2, 3)]
                for hours in (6, 24, 72, 168):
                    self.assert_counts(2, hours)
                    if hours <= 72:
                        payload = self.client.get(reverse("dashboard:timeline_data"), {"hours": hours}).json()
                        self.assertEqual(sum(value > 0 for value in payload["total"]), 2,
                                         "Distinct UTC hours must not collapse during a local clock fold")
                for row in rows:
                    row.delete(hard=True)

    def test_each_supported_and_unknown_severity_is_counted_without_rewriting_raw_data(self):
        severities = ("low", "medium", "high", "critical", "info", "unexpected", "INFO", "")
        for severity in severities:
            self.complete_event(severity=severity, timestamp=self.now - timedelta(minutes=5))
        before = list(SecurityLog.objects.order_by("pk").values())
        for hours in (1, 6, 24, 72, 168):
            with self.subTest(hours=hours):
                self.assert_counts(len(severities), hours)
                payload = self.client.get(reverse("dashboard:timeline_data"), {"hours": hours}).json()
                for severity in ("low", "medium", "high", "critical", "info"):
                    self.assertEqual(sum(payload["by_severity"][severity]), 1)
                self.assertEqual(sum(payload["by_severity"]["other"]), 3)
                for index, total in enumerate(payload["total"]):
                    self.assertEqual(sum(values[index] for values in payload["by_severity"].values()), total)
        self.assertEqual(list(SecurityLog.objects.order_by("pk").values()), before)

    def test_hour_bucket_labels_preserve_fractional_display_timezone_minutes(self):
        from django.utils import timezone

        self.complete_event(timestamp=self.now - timedelta(minutes=2))
        for minutes in (330, 345):
            for hours in (72, 168):
                with self.subTest(offset_minutes=minutes, hours=hours), timezone.override(dt_timezone(timedelta(minutes=minutes))):
                    payload = self.client.get(reverse("dashboard:timeline_data"), {"hours": hours}).json()
                    labels = [label for label, count in zip(payload["labels"], payload["total"]) if count]
                    self.assertEqual(labels, ["10/26 17:" + ("30" if minutes == 330 else "45")])

    def test_event_list_never_displays_informational_or_unknown_severities_as_low(self):
        for severity in ("low", "info", "unexpected", "INFO", "", "<img src=x>"):
            self.complete_event(timestamp=self.now, severity=severity)
        response = self.client.get(reverse("logs:list"))
        self.assertContains(response, ">Low</span>", count=1)
        for label in ("info", "unexpected", "INFO", "Unknown", "&lt;img src=x&gt;"):
            self.assertContains(response, ">" + label + "</span>")
        self.assertNotContains(response, "<img src=x>")

    def test_geography_and_provider_metadata_coverage_remains_distinct(self):
        self.complete_event(timestamp=self.now)
        self.complete_event(timestamp=self.now, latitude=None, longitude=None)
        self.complete_event(timestamp=self.now, latitude=None, longitude=None, isp="")
        self.assertEqual(self.client.get(reverse("dashboard:stats_partial")).context["total_logs"], 3)
        self.assertEqual(sum(self.client.get(reverse("dashboard:timeline_data")).json()["total"]), 3)
        self.assertEqual(self.client.get(reverse("dashboard:geographic_data")).json()["total_attacks"], 1)
        self.assertEqual(self.client.get(reverse("dashboard:isp_stats_data")).json()["total_with_isp"], 2)

    def test_timed_counts_never_include_foreign_organizations_or_unselected_servers(self):
        self.complete_event(timestamp=self.now)
        self.complete_event(timestamp=self.now, organization=self.other_org)
        self.complete_event(timestamp=self.now, source_host="another-authorized-host")
        self.assert_counts(1)

    def test_recent_and_unfiltered_event_list_keep_their_all_time_contract(self):
        for timestamp in (self.now - timedelta(days=10), self.now, self.now + timedelta(days=10)):
            self.complete_event(timestamp=timestamp)
        self.assert_counts(1)
        recent = self.client.get(reverse("dashboard:recent_logs_partial"))
        self.assertEqual(len(recent.context["recent_logs"]), 3)
        self.assertEqual(self.client.get(reverse("logs:list")).context["total_count"], 3)

    def test_invalid_or_excessive_rolling_windows_are_rejected(self):
        for hours in ("not-hours", "0", "-1", "721", "9" * 50):
            for name in ("dashboard:timeline_data", "dashboard:geographic_data", "dashboard:isp_stats_data", "logs:list"):
                with self.subTest(hours=hours, endpoint=name):
                    self.assertEqual(self.client.get(reverse(name), {"hours": hours}).status_code, 400)

    def test_dashboard_drill_through_links_preserve_the_counted_window(self):
        from html.parser import HTMLParser
        from urllib.parse import parse_qs, urlsplit

        self.complete_event(timestamp=self.now)
        self.complete_event(timestamp=self.now - timedelta(days=2))
        links = []

        class Links(HTMLParser):
            def handle_starttag(self, tag, attrs):
                values = dict(attrs)
                if (tag == "a" and values.get("class", "").startswith("dashboard-")
                        and values.get("href", "").startswith(reverse("logs:list") + "?")):
                    links.append(values["href"])

        response = self.client.get(reverse("dashboard:overview"), {"server": self.host, "org": str(self.org.pk)})
        Links().feed(response.content.decode())
        self.assertGreaterEqual(len(links), 4)
        for link in links:
            params = parse_qs(urlsplit(link).query)
            self.assertEqual(params["org"], [str(self.org.pk)])
            self.assertEqual(params["server"], [self.host])
            if "severity" in params or "ip" in params or "action" in params:
                self.assertEqual(params["hours"], ["24"])
                if "action" not in params:
                    self.assertEqual(self.client.get(link).context["total_count"], 1)
            else:
                self.assertNotIn("hours", params)

    def test_event_filter_form_and_pagination_keep_org_and_window(self):
        from html.parser import HTMLParser
        from urllib.parse import parse_qs, urlsplit

        for _ in range(55):
            self.complete_event(timestamp=self.now)
        self.complete_event(timestamp=self.now - timedelta(days=2))
        params = {"org": str(self.org.pk), "hours": "24", "server": self.host}
        response = self.client.get(reverse("logs:list"), params)
        self.assertEqual(response.context["total_count"], 55)
        self.assertContains(response, 'name="org" value="' + str(self.org.pk) + '"')
        self.assertContains(response, 'name="hours" value="24"')
        self.assertContains(response, 'org=' + str(self.org.pk))
        self.assertContains(response, 'hours=24')
        self.assertContains(response, "window.location.href = '/logs/?org=" + str(self.org.pk) + "';")
        next_links = []

        class Pagination(HTMLParser):
            def handle_starttag(self, tag, attrs):
                values = dict(attrs)
                if tag == "a" and values.get("href", "").startswith("?page=2&"):
                    next_links.append(values["href"])

        Pagination().feed(response.content.decode())
        self.assertTrue(next_links)
        for link in next_links:
            query = parse_qs(urlsplit(link).query)
            for key, value in params.items():
                self.assertEqual(query[key], [value])
        response = self.client.get(reverse("logs:list") + next_links[0])
        self.assertEqual(response.context["total_count"], 55)
        self.assertEqual(len(response.context["page_obj"]), 5)

from datetime import timedelta
from unittest import mock

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.views import redirect_to_login
from django.db import transaction
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from apps.logs.models import InventorySnapshot, SecurityLog, ServerAlias
from apps.logs.tasks import prune_inventory_snapshots
from apps.organizations.models import Organization, OrganizationMember


@override_settings(ENABLE_GEO_LOOKUP=True)
class GeoIPEnrichmentTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Test Org", slug="test-org")

    @mock.patch("apps.logs.tasks.enrich_log_with_geoip.delay", side_effect=Exception("no celery"))
    @mock.patch("apps.logs.services.geoip.GeoIPService.lookup")
    def test_auto_enrich_sync_fallback(self, mock_lookup, _mock_delay):
        mock_lookup.return_value = {
            "country_code": "US",
            "country_name": "United States",
            "city": "Mountain View",
            "region": "California",
            "latitude": 37.3861,
            "longitude": -122.0839,
            "timezone": "America/Los_Angeles",
            "asn": "AS15169",
            "isp": "Google",
            "org": "Google LLC",
        }

        log = SecurityLog.objects.create(
            organization=self.org,
            source_type="nginx",
            source_host="host-1",
            timestamp=timezone.now(),
            src_ip="8.8.8.8",
            action="allow",
            severity="low",
            raw_log="test",
        )

        log.refresh_from_db()
        self.assertTrue(log.geo_enriched)
        self.assertEqual(log.country_code, "US")
        self.assertEqual(log.city, "Mountain View")
        self.assertIsNotNone(log.latitude)

    @mock.patch("apps.logs.tasks.enrich_log_with_geoip.delay")
    def test_auto_enrich_queues_task(self, mock_delay):
        log = SecurityLog.objects.create(
            organization=self.org,
            source_type="nginx",
            source_host="host-1",
            timestamp=timezone.now(),
            src_ip="8.8.8.8",
            action="allow",
            severity="low",
            raw_log="test",
        )

        mock_delay.assert_called_with(str(log.id))


class InventoryPruneTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Test Org", slug="test-org")

    def test_prune_inventory_snapshots(self):
        old_snapshot = InventorySnapshot.objects.create(
            organization=self.org,
            source_host="server-a",
            timestamp=timezone.now(),
            payload={"os": "Ubuntu"},
        )
        InventorySnapshot.objects.filter(id=old_snapshot.id).update(
            created_at=timezone.now() - timedelta(days=31)
        )
        InventorySnapshot.objects.create(
            organization=self.org,
            source_host="server-a",
            timestamp=timezone.now(),
            payload={"os": "Ubuntu"},
        )

        deleted = prune_inventory_snapshots(days=30)
        self.assertGreaterEqual(deleted, 1)
        self.assertEqual(InventorySnapshot.objects.count(), 1)


class ServerToggleAuthorizationTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = get_user_model().objects.create_user(
            username="server-user", email="server-user@example.invalid"
        )
        cls.org = Organization.objects.create(name="Alpha", slug="alpha")
        cls.other_org = Organization.objects.create(name="Beta", slug="beta")
        cls.membership = OrganizationMember.objects.create(
            organization=cls.org, user=cls.user, role="admin"
        )
        cls.server = ServerAlias.objects.create(
            organization=cls.org, original_hostname="alpha.example.invalid", display_name="Alpha"
        )
        cls.other_server = ServerAlias.objects.create(
            organization=cls.other_org, original_hostname="beta.example.invalid", display_name="Beta"
        )

    def setUp(self):
        self.client.force_login(self.user)
        self.url = reverse("logs:toggle_server", args=[self.server.pk])

    def _assert_toggle_denied(self, server, status=404):
        before = list(ServerAlias.objects.order_by("pk").values())
        response = self.client.post(reverse("logs:toggle_server", args=[server.pk]))
        self.assertEqual(list(ServerAlias.objects.order_by("pk").values()), before)
        self.assertEqual(response.status_code, status)
        return response

    def test_owner_admin_and_analyst_can_toggle_both_states(self):
        for role in ("owner", "admin", "analyst"):
            for initial in (True, False):
                with self.subTest(role=role, initial=initial):
                    OrganizationMember.objects.filter(pk=self.membership.pk).update(role=role)
                    ServerAlias.objects.filter(pk=self.server.pk).update(is_active=initial)
                    response = self.client.post(self.url)
                    self.assertRedirects(response, reverse("logs:servers_list"), fetch_redirect_response=False)
                    self.server.refresh_from_db()
                    self.other_server.refresh_from_db()
                    self.assertEqual(self.server.is_active, not initial)
                    self.assertTrue(self.other_server.is_active)

    def test_readonly_cannot_toggle_either_state_with_stale_permissions(self):
        OrganizationMember.objects.filter(pk=self.membership.pk).update(
            role="readonly", can_manage_api_keys=True, can_create_alerts=True
        )
        for initial in (True, False):
            with self.subTest(initial=initial):
                ServerAlias.objects.filter(pk=self.server.pk).update(is_active=initial)
                self._assert_toggle_denied(self.server)

    def test_authority_in_another_tenant_does_not_grant_local_writes(self):
        OrganizationMember.objects.filter(pk=self.membership.pk).update(role="readonly")
        OrganizationMember.objects.create(organization=self.other_org, user=self.user, role="owner")
        self._assert_toggle_denied(self.server)
        response = self.client.post(reverse("logs:toggle_server", args=[self.other_server.pk]))
        self.assertEqual(response.status_code, 302)
        self.other_server.refresh_from_db()
        self.assertFalse(self.other_server.is_active)

    def test_cross_tenant_denial_for_every_role(self):
        for role in ("owner", "admin", "analyst", "readonly"):
            with self.subTest(role=role):
                OrganizationMember.objects.filter(pk=self.membership.pk).update(role=role)
                self._assert_toggle_denied(self.other_server)

    def test_anonymous_requests_redirect_without_mutation(self):
        self.client.logout()
        response = self._assert_toggle_denied(self.server, status=302)
        self.assertEqual(response.url, redirect_to_login(self.url, settings.LOGIN_URL).url)

    def test_inactive_membership_cannot_toggle(self):
        self.membership.is_active = False
        self.membership.save(update_fields=["is_active"])
        self._assert_toggle_denied(self.server)

    def test_deleted_membership_cannot_toggle(self):
        self.membership.delete()
        self.assertTrue(OrganizationMember.all_objects.filter(pk=self.membership.pk).exists())
        self._assert_toggle_denied(self.server)

    def test_membership_is_required(self):
        self.membership.delete(hard=True)
        self._assert_toggle_denied(self.server)

    def test_get_cannot_mutate(self):
        before = list(ServerAlias.objects.order_by("pk").values())
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 405)
        self.assertEqual(list(ServerAlias.objects.order_by("pk").values()), before)

    def test_post_requires_csrf_token(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.user)
        before = list(ServerAlias.objects.order_by("pk").values())
        self.assertEqual(client.post(self.url).status_code, 403)
        self.assertEqual(list(ServerAlias.objects.order_by("pk").values()), before)
        client.get(reverse("login"))
        response = client.post(self.url, HTTP_X_CSRFTOKEN=client.cookies["csrftoken"].value)
        self.assertRedirects(response, reverse("logs:servers_list"), fetch_redirect_response=False)
        self.server.refresh_from_db()
        self.assertFalse(self.server.is_active)


class ServerMutationAuthorizationTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = get_user_model().objects.create_user(
            username="server-writer", email="server-writer@example.invalid"
        )
        cls.org = Organization.objects.create(name="Alpha", slug="alpha")
        cls.other_org = Organization.objects.create(name="Beta", slug="beta")
        cls.membership = OrganizationMember.objects.create(
            organization=cls.org, user=cls.user, role="admin"
        )
        cls.server = ServerAlias.objects.create(
            organization=cls.org, original_hostname="source.example.invalid", display_name="Alpha source"
        )
        cls.target = ServerAlias.objects.create(
            organization=cls.org, original_hostname="destination.example.invalid", display_name="Alpha target"
        )
        cls.other_server = ServerAlias.objects.create(
            organization=cls.other_org, original_hostname=cls.server.original_hostname, display_name="Beta source"
        )
        cls.other_target = ServerAlias.objects.create(
            organization=cls.other_org, original_hostname=cls.target.original_hostname, display_name="Beta target"
        )
        for org in (cls.org, cls.other_org):
            for number in range(2):
                SecurityLog.objects.create(
                    organization=org, source_type="nginx", source_host=cls.server.original_hostname,
                    timestamp=timezone.now(), src_ip=f"192.0.2.{number + 1}", action="allow",
                    severity="low", raw_log="Synthetic server authorization fixture", geo_enriched=True
                )

    def setUp(self):
        self.client = Client(enforce_csrf_checks=True)
        self.client.force_login(self.user)
        self.client.get(reverse("login"))
        self.csrf = self.client.cookies["csrftoken"].value

    def _operations(self, server):
        return [
            ("update", reverse("logs:update_server", args=[server.pk]), {
                "display_name": "Updated source", "description": "Synthetic update",
                "server_type": "web", "environment": "testing",
            }),
            ("delete", reverse("logs:delete_server", args=[server.pk]), {}),
            ("migrate", reverse("logs:migrate_server", args=[server.pk]), {
                "new_hostname": self.target.original_hostname,
            }),
        ]

    def _records(self):
        return (
            list(ServerAlias.objects.order_by("pk").values()),
            list(SecurityLog.all_objects.order_by("pk").values()),
        )

    def _assert_denied(self, operation, status=404):
        _, url, data = operation
        with transaction.atomic():
            before = self._records()
            response = self.client.post(url, data, HTTP_X_CSRFTOKEN=self.csrf)
            self.assertEqual(self._records(), before)
            self.assertEqual(response.status_code, status)
            if status == 302:
                self.assertEqual(response.url, redirect_to_login(url, settings.LOGIN_URL).url)

    def _assert_success(self, operation):
        action, url, data = operation
        before_servers, before_logs = self._records()
        response = self.client.post(url, data, HTTP_X_CSRFTOKEN=self.csrf)
        self.assertRedirects(response, reverse("logs:servers_list"), fetch_redirect_response=False)
        after_servers, after_logs = self._records()
        self.assertEqual(
            [row for row in after_servers if row["organization_id"] == self.other_org.pk],
            [row for row in before_servers if row["organization_id"] == self.other_org.pk],
        )
        if action == "update":
            self.server.refresh_from_db()
            for field, value in data.items():
                self.assertEqual(getattr(self.server, field), value)
            self.assertEqual(after_logs, before_logs)
        elif action == "delete":
            self.assertFalse(ServerAlias.objects.filter(pk=self.server.pk).exists())
            self.assertTrue(ServerAlias.objects.filter(pk=self.target.pk).exists())
            self.assertEqual(after_logs, before_logs)
        else:
            self.assertFalse(ServerAlias.objects.filter(pk=self.server.pk).exists())
            self.assertTrue(ServerAlias.objects.filter(pk=self.target.pk).exists())
            self.assertEqual(
                after_logs,
                [{**row, "source_host": self.target.original_hostname}
                 if row["organization_id"] == self.org.pk else row for row in before_logs],
            )

    def test_owner_admin_and_analyst_can_mutate_servers(self):
        for role in ("owner", "admin", "analyst"):
            for operation in self._operations(self.server):
                with self.subTest(role=role, action=operation[0]), transaction.atomic():
                    OrganizationMember.objects.filter(pk=self.membership.pk).update(
                        role=role, can_manage_api_keys=False, can_create_alerts=False
                    )
                    self._assert_success(operation)
                    transaction.set_rollback(True)

    def test_readonly_denial_even_with_stale_permissions(self):
        OrganizationMember.objects.filter(pk=self.membership.pk).update(
            role="readonly", can_manage_users=True, can_manage_api_keys=True,
            can_create_alerts=True, can_export_data=True
        )
        for operation in self._operations(self.server):
            with self.subTest(action=operation[0]):
                self._assert_denied(operation)

    def test_authority_in_another_tenant_does_not_grant_local_writes(self):
        OrganizationMember.objects.filter(pk=self.membership.pk).update(role="readonly")
        OrganizationMember.objects.create(organization=self.other_org, user=self.user, role="owner")
        for operation in self._operations(self.server):
            with self.subTest(action=operation[0]):
                self._assert_denied(operation)

    def test_cross_tenant_denial_for_every_role(self):
        for role in ("owner", "admin", "analyst", "readonly"):
            OrganizationMember.objects.filter(pk=self.membership.pk).update(role=role)
            for operation in self._operations(self.other_server):
                with self.subTest(role=role, action=operation[0]):
                    self._assert_denied(operation)

    def test_anonymous_users_cannot_mutate(self):
        self.client.logout()
        self.client.get(reverse("login"))
        self.csrf = self.client.cookies["csrftoken"].value
        for operation in self._operations(self.server):
            with self.subTest(action=operation[0]):
                self._assert_denied(operation, status=302)

    def test_inactive_membership_cannot_mutate(self):
        self.membership.is_active = False
        self.membership.save(update_fields=["is_active"])
        for operation in self._operations(self.server):
            with self.subTest(action=operation[0]):
                self._assert_denied(operation)

    def test_deleted_membership_cannot_mutate(self):
        self.membership.delete()
        self.assertTrue(OrganizationMember.all_objects.filter(pk=self.membership.pk).exists())
        for operation in self._operations(self.server):
            with self.subTest(action=operation[0]):
                self._assert_denied(operation)

    def test_get_cannot_mutate(self):
        for action, url, data in self._operations(self.server):
            with self.subTest(action=action):
                before = self._records()
                self.assertEqual(self.client.get(url, data).status_code, 405)
                self.assertEqual(self._records(), before)

    def test_csrf_token_is_required_for_each_mutation(self):
        for operation in self._operations(self.server):
            action, url, data = operation
            with self.subTest(action=action), transaction.atomic():
                before = self._records()
                self.assertEqual(self.client.post(url, data).status_code, 403)
                self.assertEqual(self._records(), before)
                self._assert_success(operation)
                transaction.set_rollback(True)

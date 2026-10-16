from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.views import redirect_to_login
from django.test import TestCase
from django.urls import reverse

from apps.organizations.models import Organization, OrganizationMember

from .models import AlertHistory, AlertRule, NotificationChannel


class AlertRuleAuthorizationTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = get_user_model().objects.create_user(
            username="alert-user", email="alerts@example.com"
        )
        cls.org = Organization.objects.create(name="Alpha", slug="alpha")
        cls.other_org = Organization.objects.create(name="Beta", slug="beta")
        cls.membership = OrganizationMember.objects.create(
            organization=cls.org, user=cls.user, role="analyst"
        )
        cls.rule = AlertRule.objects.create(organization=cls.org, name="Alpha rule")
        cls.other_rule = AlertRule.objects.create(
            organization=cls.other_org, name="Beta rule", enabled=False
        )
        for rule in (cls.rule, cls.other_rule):
            AlertHistory.objects.create(
                organization=rule.organization, alert_rule=rule, event_count=12
            )
        cls.channel = NotificationChannel.objects.create(
            organization=cls.org, name="Alpha email", channel_type="email"
        )
        cls.other_channel = NotificationChannel.objects.create(
            organization=cls.other_org, name="Beta email", channel_type="email"
        )

    def setUp(self):
        self.client.force_login(self.user)

    def _records(self):
        return {
            model.__name__: list(model.all_objects.order_by("pk").values())
            for model in (AlertRule, AlertHistory, NotificationChannel)
        }

    def _assert_writes_denied(self, org, rule, create_status=302, action_status=404):
        create_url = reverse("alerts:create_alert_rule", args=[org.pk])
        operations = [
            ("get", create_url, {}, create_status),
            ("post", create_url, {"name": "Denied rule"}, create_status),
            ("post", reverse("alerts:toggle_alert_rule", args=[rule.pk]), {}, action_status),
            ("post", reverse("alerts:delete_alert_rule", args=[rule.pk]), {}, action_status),
        ]
        for method, url, data, status in operations:
            with self.subTest(method=method, url=url):
                before = self._records()
                response = getattr(self.client, method)(url, data)
                self.assertEqual(self._records(), before)
                self.assertEqual(response.status_code, status)
                if status == 302:
                    destination = (
                        reverse("alerts:alert_rules_list")
                        if "_auth_user_id" in self.client.session
                        else redirect_to_login(url, settings.LOGIN_URL).url
                    )
                    self.assertEqual(response.url, destination)

    def test_owner_admin_and_analyst_can_manage_rules(self):
        for role in ("owner", "admin", "analyst"):
            with self.subTest(role=role):
                self.membership.role = role
                self.membership.save()
                url = reverse("alerts:create_alert_rule", args=[self.org.pk])
                self.assertEqual(self.client.get(url).status_code, 200)
                response = self.client.post(
                    url,
                    {
                        "name": f"{role} rule",
                        "threshold": "25",
                        "notification_channels": [str(self.channel.pk)],
                    },
                )
                self.assertRedirects(response, reverse("alerts:alert_rules_list"))
                rule = AlertRule.objects.get(name=f"{role} rule")
                self.assertEqual(rule.organization, self.org)
                self.assertEqual(rule.created_by, self.user)
                self.assertEqual(rule.threshold, 25)
                self.assertEqual(rule.notification_channels[0]["channel_id"], str(self.channel.pk))
                self.assertTrue(rule.enabled)
                for enabled in (False, True):
                    response = self.client.post(
                        reverse("alerts:toggle_alert_rule", args=[rule.pk])
                    )
                    self.assertRedirects(response, reverse("alerts:alert_rules_list"))
                    rule.refresh_from_db()
                    self.assertEqual(rule.enabled, enabled)
                response = self.client.post(
                    reverse("alerts:delete_alert_rule", args=[rule.pk])
                )
                self.assertRedirects(response, reverse("alerts:alert_rules_list"))
                self.assertFalse(AlertRule.objects.filter(pk=rule.pk).exists())
                self.assertIsNotNone(AlertRule.all_objects.get(pk=rule.pk).deleted_at)

    def test_readonly_cannot_manage_rules_even_with_stale_permission(self):
        for role in ("owner", "admin", "analyst"):
            for can_create_alerts in (False, True):
                with self.subTest(role=role, can_create_alerts=can_create_alerts):
                    self.membership.role = role
                    self.membership.can_create_alerts = can_create_alerts
                    self.membership.save()
                    self.membership.role = "readonly"
                    self.membership.save(update_fields=["role"])
                    self.membership.refresh_from_db()
                    self.assertEqual(self.membership.role, "readonly")
                    self.assertEqual(self.membership.can_create_alerts, can_create_alerts)
                    self._assert_writes_denied(self.org, self.rule)
                    self.membership.save()
                    self._assert_writes_denied(self.org, self.rule)

    def test_readonly_cannot_enable_a_disabled_rule(self):
        OrganizationMember.objects.filter(pk=self.membership.pk).update(role="readonly")
        AlertRule.objects.filter(pk=self.rule.pk).update(enabled=False)
        self._assert_writes_denied(self.org, self.rule)

    def test_management_roles_without_alert_permission_cannot_manage_rules(self):
        for role in ("owner", "admin", "analyst"):
            with self.subTest(role=role):
                self.membership.role = role
                self.membership.can_create_alerts = False
                self.membership.save()
                self.membership.save()
                self._assert_writes_denied(self.org, self.rule)

    def test_inactive_memberships_cannot_manage_rules(self):
        for role in ("owner", "admin", "analyst", "readonly"):
            with self.subTest(role=role):
                self.membership.role = role
                self.membership.is_active = False
                self.membership.can_create_alerts = True
                self.membership.save()
                self._assert_writes_denied(self.org, self.rule)

    def test_deleted_membership_cannot_manage_rules(self):
        self.membership.delete()
        self._assert_writes_denied(self.org, self.rule)

    def test_cross_tenant_writes_are_denied_for_every_role(self):
        for role in ("owner", "admin", "analyst", "readonly"):
            with self.subTest(role=role):
                self.membership.role = role
                self.membership.save()
                self._assert_writes_denied(self.other_org, self.other_rule)

    def test_permission_in_another_tenant_does_not_grant_local_writes(self):
        self.membership.role = "analyst"
        self.membership.can_create_alerts = False
        self.membership.save()
        OrganizationMember.objects.create(
            organization=self.other_org, user=self.user, role="owner"
        )
        self.membership.save()
        self._assert_writes_denied(self.org, self.rule)
        response = self.client.post(
            reverse("alerts:toggle_alert_rule", args=[self.other_rule.pk])
        )
        self.assertRedirects(response, reverse("alerts:alert_rules_list"))
        self.other_rule.refresh_from_db()
        self.assertTrue(self.other_rule.enabled)

    def test_anonymous_requests_cannot_manage_rules(self):
        self.client.logout()
        self._assert_writes_denied(self.org, self.rule, action_status=302)

    def test_toggle_and_delete_require_post(self):
        for action in ("toggle_alert_rule", "delete_alert_rule"):
            with self.subTest(action=action):
                before = self._records()
                response = self.client.get(reverse(f"alerts:{action}", args=[self.rule.pk]))
                self.assertEqual(response.status_code, 405)
                self.assertEqual(self._records(), before)

    def test_foreign_notification_channel_cannot_be_attached(self):
        before_channels = list(NotificationChannel.all_objects.order_by("pk").values())
        response = self.client.post(
            reverse("alerts:create_alert_rule", args=[self.org.pk]),
            {
                "name": "Scoped channels",
                "organization": str(self.other_org.pk),
                "notification_channels": [str(self.channel.pk), str(self.other_channel.pk)],
            },
        )
        self.assertRedirects(response, reverse("alerts:alert_rules_list"))
        rule = AlertRule.objects.get(name="Scoped channels")
        self.assertEqual(rule.organization, self.org)
        self.assertEqual(
            [channel["channel_id"] for channel in rule.notification_channels],
            [str(self.channel.pk)],
        )
        self.assertEqual(
            list(NotificationChannel.all_objects.order_by("pk").values()), before_channels
        )

    def test_rule_and_history_lists_only_show_active_tenants_for_every_role(self):
        for role in ("owner", "admin", "analyst", "readonly"):
            with self.subTest(role=role):
                self.membership.role = role
                self.membership.save()
                response = self.client.get(reverse("alerts:alert_rules_list"))
                self.assertQuerySetEqual(response.context["rules"], [self.rule])
                self.assertQuerySetEqual(
                    response.context["recent_alerts"], list(self.rule.history.all())
                )
                response = self.client.get(reverse("alerts:alert_history"))
                self.assertQuerySetEqual(response.context["rules"], [self.rule])
                self.assertEqual(list(response.context["page_obj"]), list(self.rule.history.all()))

        self.membership.is_active = False
        self.membership.save()
        response = self.client.get(reverse("alerts:alert_rules_list"))
        self.assertQuerySetEqual(response.context["rules"], [])
        self.assertQuerySetEqual(response.context["recent_alerts"], [])
        response = self.client.get(reverse("alerts:alert_history"))
        self.assertQuerySetEqual(response.context["rules"], [])
        self.assertEqual(list(response.context["page_obj"]), [])

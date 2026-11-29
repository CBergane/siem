"""Two-organization regressions for the existing Alerts capabilities and scope."""
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.db import transaction
from django.test import Client, TestCase
from django.urls import reverse

from apps.organizations.models import Organization, OrganizationMember
from .models import AlertHistory, AlertRule, NotificationChannel


class AlertContextAuthorizationTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = get_user_model().objects.create_user(username="scope-analyst")
        cls.org = Organization.objects.create(name="Alpha", slug="alert-alpha")
        cls.other = Organization.objects.create(name="Beta", slug="alert-beta")
        cls.member = OrganizationMember.objects.create(
            user=cls.user, organization=cls.org, role="analyst")
        cls.rules, cls.alerts, cls.channels = [], [], []
        for org in (cls.org, cls.other):
            rule = AlertRule.objects.create(organization=org, name=org.name + " rule")
            cls.rules.append(rule)
            cls.alerts.append(AlertHistory.objects.create(
                organization=org, alert_rule=rule, event_count=7))
            cls.channels.append(NotificationChannel.objects.create(
                organization=org, name=org.name + " email", channel_type="email",
                config={"recipients": ["synthetic@example.com"]}))

    def setUp(self):
        self.client.force_login(self.user)

    def operations(self, index=0):
        org = (self.org, self.other)[index]
        return [
            ("create_alert_rule", org.pk, {"name": "Synthetic rule"}, True),
            ("toggle_alert_rule", self.rules[index].pk, {}, True),
            ("delete_alert_rule", self.rules[index].pk, {}, True),
            ("acknowledge_alert", self.alerts[index].pk, {}, False),
            ("add_channel", org.pk, {"name": "Test", "channel_type": "email",
                                    "recipients": "synthetic@example.com"}, False),
            ("toggle_channel", self.channels[index].pk, {}, False),
            ("delete_channel", self.channels[index].pk, {}, False),
            ("test_channel", self.channels[index].pk, {}, False),
        ]

    def records(self):
        return [list(model.all_objects.order_by("pk").values())
                for model in (AlertRule, AlertHistory, NotificationChannel)]

    def assert_operations(self, allowed, query="", index=0, forced_status=None):
        for name, pk, data, rule_write in self.operations(index):
            permitted = allowed(rule_write)
            status = forced_status or (302 if permitted or name in
                                      ("create_alert_rule", "add_channel") else 404)
            with self.subTest(action=name, query=query), transaction.atomic():
                before = self.records()
                with patch("apps.alerts.services.notifiers.NotificationService.send_test_notification",
                           return_value=True) as send:
                    response = self.client.post(reverse("alerts:" + name, args=[pk]) + query, data)
                    self.assertEqual(response.status_code, status)
                    if not permitted:
                        self.assertEqual(self.records(), before)
                        send.assert_not_called()
                    if permitted and name == "test_channel":
                        send.assert_called_once()
                transaction.set_rollback(True)

    def test_role_matrix_with_and_without_superuser_flag(self):
        OrganizationMember.objects.create(user=self.user, organization=self.other, role="analyst")
        for superuser in (False, True):
            self.user.is_superuser = superuser
            self.user.save()
            for role in ("owner", "admin", "analyst", "readonly"):
                for flag in (False, True):
                    OrganizationMember.objects.filter(user=self.user).update(
                        role=role, can_create_alerts=flag)
                    with self.subTest(superuser=superuser, role=role, capability=flag):
                        for index, org in enumerate((self.org, self.other)):
                            self.assert_operations(lambda rule: role != "readonly" and (flag or not rule),
                                                   "?org=" + str(org.pk), index=index)

    def test_writer_in_other_org_does_not_grant_selected_readonly_org_writes(self):
        OrganizationMember.objects.filter(pk=self.member.pk).update(role="readonly", can_create_alerts=True)
        OrganizationMember.objects.create(user=self.user, organization=self.other, role="owner")
        for superuser in (False, True):
            self.user.is_superuser = superuser
            self.user.save()
            self.assert_operations(lambda _: False, "?org=alert-alpha")
            self.assert_operations(lambda _: True, "?org=alert-beta", index=1)

    def test_selected_context_excludes_another_authorized_membership(self):
        OrganizationMember.objects.create(user=self.user, organization=self.other, role="owner")
        query = "?org=" + str(self.org.pk)
        self.assert_operations(lambda _: False, query, index=1)
        for route, key in (("alert_rules_list", "rules"), ("alert_history", "page_obj")):
            response = self.client.get(reverse("alerts:" + route) + query)
            rows = response.context[key]
            self.assertEqual({row.organization_id for row in rows}, {self.org.pk})
        channels = self.client.get(reverse("alerts:integrations_list") + query)
        self.assertEqual(set(channels.context["channels_by_org"]), {self.org.pk})

    def test_unauthorized_malformed_and_duplicate_selections_are_forbidden(self):
        for query in ("?org=" + str(self.other.pk), "?org=", "?org=invalid",
                      "?org=alert-alpha&org=alert-alpha"):
            self.assert_operations(lambda _: False, query, forced_status=403)
            for route in ("alert_rules_list", "alert_history", "integrations_list"):
                self.assertEqual(self.client.get(reverse("alerts:" + route) + query).status_code, 403)

    def test_superuser_with_one_both_and_neither_membership(self):
        self.user.is_superuser = True
        self.user.save()
        self.assert_operations(lambda _: True, "?org=alert-alpha")
        other_member = OrganizationMember.objects.create(
            user=self.user, organization=self.other, role="analyst")
        self.assert_operations(lambda _: False, forced_status=403)
        for route in ("alert_rules_list", "alert_history", "integrations_list"):
            self.assertEqual(self.client.get(reverse("alerts:" + route)).status_code, 403)
        self.assert_operations(lambda _: True, "?org=alert-beta", index=1)
        other_member.delete()
        self.member.delete()
        self.assert_operations(lambda _: False)
        self.assert_operations(lambda _: False, "?org=alert-alpha", forced_status=403)
        self.assertEqual(list(self.client.get(reverse("alerts:alert_history")).context["page_obj"]), [])

    def test_inactive_or_deleted_membership_cannot_select_org(self):
        for deleted in (False, True):
            with transaction.atomic():
                if deleted:
                    self.member.delete()
                else:
                    OrganizationMember.objects.filter(pk=self.member.pk).update(is_active=False)
                self.assert_operations(lambda _: False, "?org=alert-alpha", forced_status=403)
                transaction.set_rollback(True)

    def test_csrf_required_for_all_mutations_and_object_actions_are_post_only(self):
        csrf = Client(enforce_csrf_checks=True)
        csrf.force_login(self.user)
        for name, pk, data, _ in self.operations():
            url = reverse("alerts:" + name, args=[pk])
            self.assertEqual(csrf.post(url, data).status_code, 403)
            if name not in ("create_alert_rule", "add_channel"):
                self.assertEqual(self.client.get(url).status_code, 405)

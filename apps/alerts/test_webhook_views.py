"""Synthetic PostgreSQL regressions for configuration, audit metadata and login logs."""
import json
import secrets
from unittest.mock import Mock, patch

from django.contrib.auth import get_user_model
from django.contrib.messages import get_messages
from django.db import DatabaseError
from django.test import TestCase
from django.urls import reverse

from apps.logs.models import SecurityLog
from apps.organizations.models import Organization, OrganizationMember
from .models import AlertHistory, AlertRule, NotificationChannel
from .services.alert_checker import AlertChecker
from .services.encryption import WebhookEncryption
from .services.evaluator import AlertEvaluator
from .services.notifiers import NotificationService
from .test_webhook_security import AUTH_MARKER, BODY_MARKER, MARKERS, provider_url


class WebhookConfigurationTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.password = secrets.token_urlsafe(24)
        cls.user = get_user_model().objects.create_user(
            username="r6b2-owner", email="r6b2-owner@example.invalid", password=cls.password)
        cls.org = Organization.objects.create(name="Fictional R6B2", slug="r6b2-fictional")
        cls.other = Organization.objects.create(name="Other Fictional R6B2", slug="r6b2-other")
        cls.member = OrganizationMember.objects.create(user=cls.user, organization=cls.org, role="owner")

    def setUp(self):
        self.client.force_login(self.user)
        self.url = reverse("alerts:add_channel", args=[self.org.pk])
        self.data = {"channel_type": "discord", "name": "Fictional channel", "webhook_url": provider_url("discord")}

    def assert_safe(self, value):
        for marker in MARKERS:
            self.assertNotIn(marker, str(value))

    def messages(self, response):
        return [str(message) for message in get_messages(response.wsgi_request)]

    def test_configuration_encrypts_exact_url_and_authorized_delivery_preserves_it(self):
        for provider in ("discord", "slack"):
            with self.subTest(provider=provider):
                url = provider_url(provider)
                response = self.client.post(self.url, {**self.data, "channel_type": provider, "webhook_url": url})
                self.assertEqual(response.status_code, 302)
                target = NotificationChannel.objects.get(channel_type=provider)
                self.assertEqual(target.organization, self.org)
                self.assertEqual(target.created_by, self.user)
                self.assertNotEqual(target.config["webhook_url"], url)
                self.assertEqual(WebhookEncryption.decrypt(target.config["webhook_url"]), url)
                self.assert_safe(self.messages(response))
                with patch("apps.alerts.services.notifiers.requests.post", return_value=Mock(status_code=200)) as post:
                    result = self.client.post(reverse("alerts:test_channel", args=[target.pk]))
                self.assertEqual(result.status_code, 302)
                post.assert_called_once()
                self.assertEqual(post.call_args.args[0], url)
                self.assertIs(post.call_args.kwargs["allow_redirects"], False)
                target.refresh_from_db()
                self.assertTrue(target.verified)
                self.assert_safe(self.messages(result))

    def test_rejected_configuration_never_encrypts_persists_or_sends(self):
        with patch.object(WebhookEncryption, "encrypt", return_value="R6B2_FAKE_CIPHER") as encrypt, \
                patch("apps.alerts.services.notifiers.requests.post") as post:
            response = self.client.post(self.url, {**self.data, "webhook_url": "https://discord.com.attacker.invalid/" + AUTH_MARKER})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, self.url)
        self.assertFalse(NotificationChannel.objects.exists())
        encrypt.assert_not_called()
        post.assert_not_called()
        self.assert_safe(self.messages(response))

    def test_encryption_failure_returns_generic_error_without_exception_material(self):
        with patch.object(WebhookEncryption, "encrypt", side_effect=ValueError(" ".join(MARKERS))), \
                self.assertLogs("apps.alerts.views", level="ERROR") as logs:
            response = self.client.post(self.url, self.data)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, self.url)
        self.assertFalse(NotificationChannel.objects.exists())
        self.assert_safe(logs.output)
        self.assert_safe(self.messages(response))
        self.assertIn("ValueError", str(logs.output))

    def test_storage_failure_returns_generic_error_without_encrypted_config(self):
        with patch.object(NotificationChannel.objects, "create", side_effect=DatabaseError(" ".join(MARKERS))), \
                self.assertLogs("apps.alerts.views", level="ERROR") as logs:
            response = self.client.post(self.url, self.data)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, self.url)
        self.assertFalse(NotificationChannel.objects.exists())
        self.assert_safe(logs.output)
        self.assert_safe(self.messages(response))

    def test_readonly_and_foreign_organization_cannot_reach_configuration_or_transport(self):
        for readonly in (False, True):
            OrganizationMember.objects.filter(pk=self.member.pk).update(role="readonly" if readonly else "owner")
            url = self.url if readonly else reverse("alerts:add_channel", args=[self.other.pk])
            with self.subTest(readonly=readonly), patch.object(WebhookEncryption, "encrypt") as encrypt, \
                    patch("apps.alerts.services.notifiers.requests.post") as post:
                response = self.client.post(url, self.data)
                self.assertEqual(response.status_code, 302)
                self.assertFalse(NotificationChannel.objects.exists())
                encrypt.assert_not_called()
                post.assert_not_called()

    def test_active_alert_failure_metadata_and_counters_exclude_response_secrets(self):
        target = NotificationChannel.objects.create(organization=self.org, name="Fictional", channel_type="discord",
            config={"webhook_url": WebhookEncryption.encrypt(provider_url("discord"))})
        rule = AlertRule.objects.create(organization=self.org, name="Fictional rule",
            notification_channels=[{"channel_id": str(target.pk)}])
        alert = AlertHistory.objects.create(organization=self.org, alert_rule=rule, event_count=1)
        details = {"event_count": 1, "time_window": "5 minutes", "filters": {
            "source_type": "All", "action": "All", "severity": "All"}}
        with patch("apps.alerts.services.notifiers.requests.post", return_value=Mock(status_code=500, text=BODY_MARKER)), \
                self.assertLogs("apps.alerts.services.notifiers", level="ERROR") as logs:
            metadata = AlertChecker._send_notifications(rule, alert, details)
        self.assertFalse(metadata[0]["success"])
        self.assert_safe(json.dumps(metadata))
        self.assert_safe(logs.output)
        target.refresh_from_db()
        self.assertEqual(target.failed_notifications, 1)
        self.assertEqual(target.total_notifications, 0)

    def test_legacy_notification_error_never_persists_raw_exception(self):
        target = NotificationChannel.objects.create(organization=self.org, name="Fictional", channel_type="discord")
        rule = AlertRule.objects.create(organization=self.org, name="Fictional rule",
            notification_channels=[{"channel_id": str(target.pk)}])
        alert = AlertHistory.objects.create(organization=self.org, alert_rule=rule, event_count=1)
        # The legacy adapter is inactive; fault injection must not activate or repair it.
        with patch.object(NotificationService, "send_alert_notification", create=True,
                          side_effect=RuntimeError(provider_url("discord"))), \
                self.assertLogs("apps.alerts.services.evaluator", level="ERROR") as logs:
            AlertEvaluator._send_notifications(rule, alert)
        alert.refresh_from_db()
        self.assertFalse(alert.notifications_sent[0]["success"])
        self.assert_safe(json.dumps(alert.notifications_sent))
        self.assert_safe(logs.output)

    def test_login_audit_failure_is_sanitized_and_session_still_created(self):
        self.client.logout()
        with patch.object(SecurityLog.objects, "create", side_effect=RuntimeError(AUTH_MARKER)), \
                self.assertLogs("apps.core.views", level="WARNING") as logs:
            response = self.client.post(reverse("login"), {"username": self.user.email, "password": self.password})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse("dashboard:overview"))
        self.assertEqual(self.client.session["_auth_user_id"], str(self.user.pk))
        self.assert_safe(logs.output)
        self.assertIn("RuntimeError", str(logs.output))

    def test_invalid_login_does_not_log_password_or_create_session(self):
        self.client.logout()
        with self.assertLogs("apps.core.views", level="WARNING") as logs:
            response = self.client.post(reverse("login"), {"username": self.user.email, "password": AUTH_MARKER},
                                        HTTP_AUTHORIZATION="Bearer " + AUTH_MARKER)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertIn("Failed login attempt", str(logs.output))
        self.assert_safe(logs.output)

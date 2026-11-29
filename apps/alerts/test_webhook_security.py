"""Synthetic URL/transport boundaries; never contact a notification provider."""
import logging
import os
import uuid
from types import SimpleNamespace
from unittest.mock import Mock, patch

import requests
from django.test import SimpleTestCase

from apps.core.views import _notify_discord
from .services.encryption import WebhookEncryption
from .services.notifiers import NotificationService
from .services.validators import WebhookValidator


PATH_MARKER = "R6B2_FAKE_PATH_MARKER"
QUERY_MARKER = "R6B2_FAKE_QUERY_MARKER"
BODY_MARKER = "R6B2_FAKE_RESPONSE_MARKER"
AUTH_MARKER = "R6B2_FAKE_AUTH_MARKER"
CIPHER_MARKER = "R6B2_FAKE_CIPHERTEXT_MARKER"
KEY_MARKER = "R6B2_FAKE_KEY_MARKER"
MARKERS = (PATH_MARKER, QUERY_MARKER, BODY_MARKER, AUTH_MARKER, CIPHER_MARKER, KEY_MARKER)


def provider_url(provider):
    host = "discord.com" if provider == "discord" else "hooks.slack.com"
    return f"https://{host}/synthetic/{PATH_MARKER}%2Fpart?token={QUERY_MARKER}&wait=true"


def channel(provider):
    return SimpleNamespace(pk=uuid.uuid4(), name=PATH_MARKER, channel_type=provider,
                           config={"webhook_url": CIPHER_MARKER})


class WebhookDestinationTests(SimpleTestCase):
    def test_exact_provider_hosts_case_and_default_port(self):
        for provider, host in (("discord", "discord.com"), ("discord", "discordapp.com"),
                               ("slack", "hooks.slack.com")):
            for authority in (host, host.upper(), host + ":443"):
                with self.subTest(provider=provider, authority=authority):
                    self.assertEqual(WebhookValidator.validate_url(
                        f"https://{authority}/synthetic/{PATH_MARKER}?token={QUERY_MARKER}", provider), (True, ""))

    def rejected(self, value, provider="discord"):
        accepted, error = WebhookValidator.validate_url(value, provider)
        self.assertFalse(accepted)
        self.assertTrue(error)
        for marker in MARKERS:
            self.assertNotIn(marker, error)

    def test_provider_suffix_prefix_and_unapproved_aliases(self):
        for provider, host in (("discord", "discord.com"), ("slack", "hooks.slack.com")):
            for deceptive in (host + ".attacker.invalid", "attacker-" + host,
                              "unapproved." + host, "attacker.invalid"):
                with self.subTest(provider=provider, host=deceptive):
                    self.rejected(f"https://{deceptive}/{PATH_MARKER}", provider)

    def test_userinfo_is_never_a_provider_authority(self):
        for value in (f"https://discord.com@127.0.0.1/{PATH_MARKER}",
                      f"https://user:{AUTH_MARKER}@discord.com/{PATH_MARKER}",
                      f"https://discord.com@attacker.invalid/{PATH_MARKER}"):
            with self.subTest(case=value.split("/")[0]):
                self.rejected(value)

    def test_malformed_schemes_controls_and_backslashes(self):
        for value in ("//discord.com/path", "http://discord.com/path", "ftp://discord.com/path",
                      "javascript:synthetic", "data:text/plain,synthetic", "https:/discord.com/path",
                      "https://[", "https://discord.com:/path", "https://discord.com:bad/path",
                      "https://discord.com:65536/path", " https://discord.com/path",
                      "https://dis\tcord.com/path", "https://discord.com/path\n", "\x00https://discord.com/path",
                      r"https://discord.com\@attacker.invalid/path", "https://discord.com/path#fragment"):
            with self.subTest(value=value):
                self.rejected(value)

    def test_trailing_dot_idna_and_encoded_authorities_are_not_aliases(self):
        for value in ("https://discord.com./path", "https://%64iscord.com/path",
                      "https://discord%2ecom/path", "https://d\u0456scord.com/path",
                      "https://\uff44iscord.com/path", "https://xn--discord-9jg.com/path"):
            with self.subTest(value=value):
                self.rejected(value)

    def test_provider_ports_ip_literals_and_internal_services_are_rejected(self):
        for authority in ("discord.com:80", "discord.com:8443", "discord.com:0", "127.0.0.1",
                          "10.0.0.1", "192.168.1.1", "169.254.169.254", "[::1]", "2130706433",
                          "localhost", "redis", "discord.com.service.cluster.local"):
            with self.subTest(authority=authority):
                self.rejected("https://" + authority + "/" + PATH_MARKER)

    def test_unknown_types_and_nontext_values_fail_closed(self):
        self.rejected("https://discord.com/path", "unknown")
        for value in (None, "", b"https://discord.com/path", {}, 123):
            with self.subTest(type=type(value).__name__):
                self.rejected(value)

    def test_generic_https_configuration_does_not_activate_a_sender(self):
        self.assertEqual(WebhookValidator.validate_url("https://custom.example.invalid:8443/path", "webhook"), (True, ""))
        with patch("apps.alerts.services.notifiers.requests.post") as transport:
            generic = channel("webhook")
            self.assertFalse(NotificationService.send_test_notification(generic))
            self.assertFalse(NotificationService.send_alert(generic, {}))
            transport.assert_not_called()


class WebhookDeliveryTests(SimpleTestCase):
    def assert_safe(self, value):
        for marker in MARKERS:
            self.assertNotIn(marker, str(value))

    def deliver(self, provider, url, *, response=None, error=None, test=False):
        with patch.object(WebhookEncryption, "decrypt", return_value=url), \
                patch("apps.alerts.services.notifiers.requests.post", return_value=response, side_effect=error) as post, \
                self.assertLogs("apps.alerts.services.notifiers", level=logging.INFO) as logs:
            target = channel(provider)
            result = (NotificationService.send_test_notification(target) if test else
                      NotificationService.send_alert(target, {"title": "Synthetic alert", "message": "Fictional data"}))
        return result, post, logs.output

    def test_legitimate_payload_url_and_success_status_are_preserved(self):
        for provider, code in (("discord", 200), ("discord", 204), ("slack", 200)):
            for test in (False, True):
                with self.subTest(provider=provider, code=code, test=test):
                    url = provider_url(provider)
                    result, post, logs = self.deliver(provider, url, response=Mock(status_code=code), test=test)
                    self.assertTrue(result)
                    post.assert_called_once()
                    self.assertEqual(post.call_args.args[0], url)
                    self.assertIs(post.call_args.kwargs.get("allow_redirects"), False)
                    self.assertEqual(post.call_args.kwargs["timeout"], 10)
                    self.assertIn("embeds" if provider == "discord" else "text", post.call_args.kwargs["json"])
                    self.assert_safe(logs)

    def test_configuration_bypass_cannot_reach_either_provider_transport(self):
        for provider in ("discord", "slack"):
            for url in ("https://discord.com.attacker.invalid/" + PATH_MARKER,
                        "https://hooks.slack.com@127.0.0.1/" + PATH_MARKER):
                for test in (False, True):
                    with self.subTest(provider=provider, test=test):
                        result, post, logs = self.deliver(provider, url, response=Mock(status_code=200), test=test)
                        self.assertFalse(result)
                        post.assert_not_called()
                        self.assert_safe(logs)

    def test_redirects_are_unsuccessful_and_never_followed(self):
        for provider in ("discord", "slack"):
            for code in (301, 302, 307, 308):
                with self.subTest(provider=provider, code=code):
                    response = Mock(status_code=code, text=BODY_MARKER,
                                    headers={"Location": "https://attacker.invalid/" + PATH_MARKER,
                                             "Authorization": AUTH_MARKER})
                    result, post, logs = self.deliver(provider, provider_url(provider), response=response)
                    self.assertFalse(result)
                    post.assert_called_once()
                    self.assertIs(post.call_args.kwargs.get("allow_redirects"), False)
                    self.assertIn(str(code), str(logs))
                    self.assert_safe(logs)

    def test_error_response_bodies_headers_and_exception_urls_are_not_logged(self):
        for provider in ("discord", "slack"):
            with self.subTest(provider=provider):
                result, _, logs = self.deliver(provider, provider_url(provider),
                    response=Mock(status_code=500, text=BODY_MARKER, headers={"Authorization": AUTH_MARKER}))
                self.assertFalse(result)
                self.assert_safe(logs)
                error = requests.ConnectionError(provider_url(provider) + " " + AUTH_MARKER + " " + BODY_MARKER)
                result, _, logs = self.deliver(provider, provider_url(provider), error=error)
                self.assertFalse(result)
                self.assertIn("ConnectionError", str(logs))
                self.assert_safe(logs)

    def test_decryption_failure_is_sanitized_before_any_transport(self):
        for provider in ("discord", "slack"):
            with self.subTest(provider=provider), \
                    patch.object(WebhookEncryption, "decrypt", side_effect=ValueError(" ".join(MARKERS))), \
                    patch("apps.alerts.services.notifiers.requests.post") as post, \
                    self.assertLogs("apps.alerts.services.notifiers", level="ERROR") as logs:
                self.assertFalse(NotificationService.send_test_notification(channel(provider)))
                post.assert_not_called()
            self.assert_safe(logs.output)
            self.assertIn("ValueError", str(logs.output))

    def test_crypto_helper_logs_only_category_without_changing_raised_exception(self):
        for method in (WebhookEncryption.encrypt, WebhookEncryption.decrypt):
            with self.subTest(method=method.__name__), \
                    patch.object(WebhookEncryption, "get_cipher", side_effect=ValueError(" ".join(MARKERS))), \
                    self.assertLogs("apps.alerts.services.encryption", level="ERROR") as logs:
                with self.assertRaises(ValueError):
                    method(CIPHER_MARKER)
            self.assert_safe(logs.output)
            self.assertIn("ValueError", str(logs.output))

    def test_email_error_does_not_log_provider_authentication_credentials(self):
        target = SimpleNamespace(config={"recipients": ["synthetic@example.invalid"]})
        with patch("apps.alerts.services.notifiers.send_mail", side_effect=RuntimeError(AUTH_MARKER)), \
                self.assertLogs("apps.alerts.services.notifiers", level="ERROR") as logs:
            self.assertFalse(NotificationService._send_email(target, "Synthetic", "Fictional"))
        self.assert_safe(logs.output)


class CoreDiscordWebhookTests(SimpleTestCase):
    def assert_safe(self, value):
        for marker in MARKERS:
            self.assertNotIn(marker, str(value))

    def notify(self, url, response=None, error=None):
        request = SimpleNamespace(email="synthetic@example.invalid", full_name="Fictional", company="Fictional",
                                  message="Synthetic request", ip_address="192.0.2.55")
        with patch.dict(os.environ, {"ENABLE_DISCORD_NOTIFICATIONS": "true", "DISCORD_WEBHOOK_URL": url}), \
                patch("apps.core.views.requests.post", return_value=response, side_effect=error) as post:
            result = _notify_discord(request)
        return result, post

    def test_core_rejects_unapproved_destination_before_transport(self):
        with self.assertLogs("apps.core.views", level="WARNING") as logs:
            _, post = self.notify("https://discord.com.attacker.invalid/" + PATH_MARKER, Mock(status_code=204))
        post.assert_not_called()
        self.assert_safe(logs.output)

    def test_core_success_preserves_payload_and_disables_redirects(self):
        _, post = self.notify(provider_url("discord"), Mock(status_code=204))
        post.assert_called_once()
        self.assertEqual(post.call_args.args[0], provider_url("discord"))
        self.assertIs(post.call_args.kwargs.get("allow_redirects"), False)
        self.assertEqual(post.call_args.kwargs["timeout"], 5)
        self.assertIn("synthetic@example.invalid", post.call_args.kwargs["json"]["content"])

    def test_core_redirects_response_bodies_and_exception_messages_are_safe(self):
        for code in (301, 302, 307, 308, 500):
            with self.subTest(code=code), self.assertLogs("apps.core.views", level="WARNING") as logs:
                _, post = self.notify(provider_url("discord"), Mock(status_code=code, text=BODY_MARKER,
                    headers={"Location": "https://attacker.invalid/" + PATH_MARKER, "Authorization": AUTH_MARKER}))
            post.assert_called_once()
            self.assertIs(post.call_args.kwargs.get("allow_redirects"), False)
            self.assert_safe(logs.output)
        with self.assertLogs("apps.core.views", level="WARNING") as logs:
            self.notify(provider_url("discord"), error=requests.ConnectionError(provider_url("discord")))
        self.assert_safe(logs.output)
        self.assertIn("ConnectionError", str(logs.output))

import hashlib
import hmac
import json
import time
from datetime import timedelta
from io import BytesIO
from unittest import mock

from django.core.handlers.asgi import ASGIRequest
from django.test import TestCase, override_settings
from django.urls import resolve, reverse
from django.utils import timezone

from apps.ingest.authentication import TIMESTAMP_SKEW_SECONDS
from apps.ingest.hmac_v2 import sign_v2
from apps.logs.models import SecurityLog, ServiceSnapshot, InventorySnapshot
from apps.organizations.models import APIKey, Agent, Organization


class AgentSignatureTests(TestCase):
    def setUp(self):
        self.organization = Organization.objects.create(name="Test Org", slug="test-org")
        self.api_key_value = APIKey.generate_key()
        self.api_key = APIKey(organization=self.organization, name="Agent Key")
        self.api_key.encrypt_key(self.api_key_value)
        self.api_key.save()
        self.agent_secret = Agent.generate_secret()
        self.agent = Agent(
            agent_id="agent-1",
            organization=self.organization,
            is_active=True,
        )
        self.agent.set_secret(self.agent_secret)
        self.agent.save()

        self.url = reverse("ingest:ingest_fail2ban")
        self.body_dict = {"log": "[sshd] Ban 10.0.0.1"}
        self.body = json.dumps(self.body_dict)

    def _signature(self, body: str) -> str:
        return hmac.new(self.agent_secret.encode(), body.encode(), hashlib.sha256).hexdigest()

    def _headers(self, *, timestamp=None, signature=None, agent_id=None):
        ts = timestamp if timestamp is not None else int(time.time())
        sig = signature if signature is not None else self._signature(self.body)
        return {
            "HTTP_AUTHORIZATION": f"Bearer {self.api_key_value}",
            "HTTP_X_AGENT_ID": agent_id or self.agent.agent_id,
            "HTTP_X_TIMESTAMP": str(ts),
            "HTTP_X_SIGNATURE": sig,
        }

    @override_settings(ENABLE_GEO_LOOKUP=True)
    @mock.patch("apps.logs.tasks.enrich_log_with_geoip.delay")
    def test_valid_request(self, mock_geoip_delay):
        response = self.client.post(
            self.url,
            data=self.body,
            content_type="application/json",
            **self._headers(),
        )
        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.json()["logs_created"], 1)
        log = SecurityLog.objects.get(organization=self.organization)
        self.assertEqual(log.src_ip, "10.0.0.1")
        self.agent.refresh_from_db()
        self.assertIsNotNone(self.agent.last_seen_at)
        mock_geoip_delay.assert_called_once_with(str(log.pk))

    def test_unknown_agent(self):
        response = self.client.post(
            self.url,
            data=self.body,
            content_type="application/json",
            **self._headers(agent_id="missing-agent"),
        )
        self.assertEqual(response.status_code, 403)

    def test_agent_wrong_org(self):
        other_org = Organization.objects.create(name="Other Org", slug="other-org")
        other_agent = Agent.objects.create(
            agent_id="agent-other",
            organization=other_org,
            is_active=True,
        )
        response = self.client.post(
            self.url,
            data=self.body,
            content_type="application/json",
            **self._headers(agent_id=other_agent.agent_id),
        )
        self.assertEqual(response.status_code, 403)

    def test_agent_inactive(self):
        self.agent.is_active = False
        self.agent.save(update_fields=["is_active"])
        response = self.client.post(
            self.url,
            data=self.body,
            content_type="application/json",
            **self._headers(),
        )
        self.assertEqual(response.status_code, 403)

    def test_invalid_signature(self):
        bad_signature = hmac.new(b"wrong-secret", self.body.encode(), hashlib.sha256).hexdigest()
        response = self.client.post(
            self.url,
            data=self.body,
            content_type="application/json",
            **self._headers(signature=bad_signature),
        )
        self.assertEqual(response.status_code, 401)
        self.assertFalse(SecurityLog.objects.exists())
        self.agent.refresh_from_db()
        self.assertIsNone(self.agent.last_seen_at)

    def test_expired_timestamp(self):
        old_ts = int(time.time()) - (TIMESTAMP_SKEW_SECONDS + 10)
        response = self.client.post(
            self.url,
            data=self.body,
            content_type="application/json",
            **self._headers(timestamp=old_ts),
        )
        self.assertEqual(response.status_code, 401)


class ServiceInventoryTests(TestCase):
    def setUp(self):
        self.organization = Organization.objects.create(name="Test Org", slug="test-org")
        self.api_key_value = APIKey.generate_key()
        self.api_key = APIKey(organization=self.organization, name="Agent Key")
        self.api_key.encrypt_key(self.api_key_value)
        self.api_key.save()
        self.agent_secret = Agent.generate_secret()
        self.agent = Agent(
            agent_id="agent-1",
            organization=self.organization,
            is_active=True,
        )
        self.agent.set_secret(self.agent_secret)
        self.agent.save()

        self.url = reverse("ingest:ingest_service_inventory")
        self.body_dict = {
            "server_name": "host-01",
            "services": [{"name": "ssh.service", "state": "active", "enabled": True}],
        }
        self.body = json.dumps(self.body_dict)

    def _signature(self, body: str) -> str:
        return hmac.new(self.agent_secret.encode(), body.encode(), hashlib.sha256).hexdigest()

    def _headers(self, body: str):
        return {
            "HTTP_AUTHORIZATION": f"Bearer {self.api_key_value}",
            "HTTP_X_AGENT_ID": self.agent.agent_id,
            "HTTP_X_TIMESTAMP": str(int(time.time())),
            "HTTP_X_SIGNATURE": self._signature(body),
        }

    def test_missing_services(self):
        body = json.dumps({"server_name": "host-01"})
        response = self.client.post(
            self.url,
            data=body,
            content_type="application/json",
            **self._headers(body),
        )
        self.assertEqual(response.status_code, 400)

    def test_invalid_auth(self):
        response = self.client.post(
            self.url,
            data=self.body,
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 401)

    def test_valid_inventory(self):
        response = self.client.post(
            self.url,
            data=self.body,
            content_type="application/json",
            **self._headers(self.body),
        )
        self.assertEqual(response.status_code, 202)
        self.assertEqual(ServiceSnapshot.objects.count(), 1)


class InventorySnapshotTests(TestCase):
    def setUp(self):
        self.organization = Organization.objects.create(name="Test Org", slug="test-org")
        self.api_key_value = APIKey.generate_key()
        self.api_key = APIKey(organization=self.organization, name="Agent Key")
        self.api_key.encrypt_key(self.api_key_value)
        self.api_key.save()
        self.agent_secret = Agent.generate_secret()
        self.agent = Agent(
            agent_id="agent-1",
            organization=self.organization,
            is_active=True,
        )
        self.agent.set_secret(self.agent_secret)
        self.agent.save()

        self.url = reverse("ingest:ingest_inventory")
        self.body_dict = {
            "server_name": "host-01",
            "payload": {"os": "Ubuntu", "kernel": "6.8.0", "uptime_seconds": 120},
        }
        self.body = json.dumps(self.body_dict)

    def _signature(self, body: str) -> str:
        return hmac.new(self.agent_secret.encode(), body.encode(), hashlib.sha256).hexdigest()

    def _headers(self, body: str):
        return {
            "HTTP_AUTHORIZATION": f"Bearer {self.api_key_value}",
            "HTTP_X_AGENT_ID": self.agent.agent_id,
            "HTTP_X_TIMESTAMP": str(int(time.time())),
            "HTTP_X_SIGNATURE": self._signature(body),
        }

    def test_invalid_auth(self):
        response = self.client.post(
            self.url,
            data=self.body,
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 401)

    def test_valid_inventory(self):
        response = self.client.post(
            self.url,
            data=self.body,
            content_type="application/json",
            **self._headers(self.body),
        )
        self.assertEqual(response.status_code, 202)
        self.assertEqual(InventorySnapshot.objects.count(), 1)


@override_settings(ENABLE_GEO_LOOKUP=False)
class IngestionAuthorizationTests(TestCase):
    log_payloads = {
        "haproxy": (
            '10.0.0.1:54321 [01/Jan/2024:12:00:00.000] frontend backend/server1 '
            '0/0/0/12/12 200 1234 - - ---- 1/1/0/0/0 0/0 "GET /test HTTP/1.1"'
        ),
        "nginx": '10.0.0.1 - - [01/Jan/2024:12:00:00 +0000] "GET /test HTTP/1.1" 200 1234',
        "crowdsec": {"value": "10.0.0.1", "type": "ban", "scenario": "audit-test"},
        "fail2ban": "[sshd] Ban 10.0.0.1",
    }
    record_models = (SecurityLog, ServiceSnapshot, InventorySnapshot)

    @classmethod
    def setUpTestData(cls):
        cls.organization = Organization.objects.create(name="Ingest Alpha", slug="ingest-alpha")
        cls.other_org = Organization.objects.create(name="Ingest Beta", slug="ingest-beta")
        cls.api_key_value = APIKey.generate_key()
        cls.api_key = APIKey(organization=cls.organization, name="Ingestion key")
        cls.api_key.encrypt_key(cls.api_key_value)
        cls.api_key.save()
        cls.old_activity = timezone.now() - timedelta(hours=1)
        cls.agent_secret = Agent.generate_secret()
        cls.agent = Agent(
            organization=cls.organization, agent_id="ingest-alpha-agent", last_seen_at=cls.old_activity,
        )
        cls.agent.set_secret(cls.agent_secret)
        cls.agent.save()
        cls.foreign_secret = Agent.generate_secret()
        cls.foreign_agent = Agent(organization=cls.other_org, agent_id="ingest-beta-agent")
        cls.foreign_agent.set_secret(cls.foreign_secret)
        cls.foreign_agent.save()

    def _log_cases(self):
        for source, message in self.log_payloads.items():
            data = {"decisions": [message]} if source == "crowdsec" else {"log": message}
            yield f"ingest_{source}", data, SecurityLog, 202
            yield "ingest_generic", {"source_type": source, "message": message}, SecurityLog, 201

    def _cases(self):
        return [case for case in self._log_cases() if case[0] != "ingest_generic"] + [
            ("ingest_generic", {"source_type": "fail2ban", "message": self.log_payloads["fail2ban"]}, SecurityLog, 201),
            ("ingest_service_inventory", {"services": [{"name": "ssh.service"}]}, ServiceSnapshot, 202),
            ("ingest_inventory", {"payload": {"hostname": "host-01"}}, InventorySnapshot, 202),
        ]

    def _post(self, case, *, bearer=False, agent=None, secret=None, signature=None, version=None):
        body = json.dumps(case[1]).encode()
        headers = {
            "HTTP_X_AGENT_ID": (agent or self.agent).agent_id,
            "HTTP_X_TIMESTAMP": str(int(time.time())),
            "HTTP_X_SIGNATURE": signature or hmac.new(
                (secret or self.agent_secret).encode(), body, hashlib.sha256,
            ).hexdigest(),
        }
        if bearer:
            headers["HTTP_AUTHORIZATION"] = f"Bearer {self.api_key_value}"
        else:
            headers["HTTP_X_API_KEY"] = self.api_key_value
        if version is not None:
            headers["HTTP_X_HMAC_VERSION"] = version
        return self.client.post(
            reverse(f"ingest:{case[0]}"), data=body, content_type="application/json", **headers,
        )

    def _state(self):
        return (
            tuple(model.all_objects.count() for model in self.record_models),
            list(Agent.all_objects.order_by("pk").values_list("pk", "last_seen_at")),
            list(APIKey.all_objects.order_by("pk").values_list("pk", "last_used_at", "total_requests")),
        )

    def _assert_rejected(self, case, status=403, **kwargs):
        before = self._state()
        response = self._post(case, **kwargs)
        self.assertEqual(response.status_code, status, response.content)
        self.assertEqual(self._state(), before)

    def _assert_accepted(self, case, **kwargs):
        model = case[2]
        before = model.objects.count()
        response = self._post(case, **kwargs)
        self.assertEqual(response.status_code, case[3], response.content)
        self.assertEqual(model.objects.count(), before + 1)
        record = model.objects.latest("created_at")
        self.assertEqual(record.organization_id, self.organization.pk)
        if model is SecurityLog:
            source = case[1].get("source_type", case[0].removeprefix("ingest_"))
            self.assertEqual(record.source_type, source)
        self.agent.refresh_from_db()
        self.assertGreater(self.agent.last_seen_at, self.old_activity)
        self.api_key.refresh_from_db()
        self.assertIsNotNone(self.api_key.last_used_at)

    def test_valid_credentials_with_unrestricted_sources_on_all_routes(self):
        for case in self._cases():
            for version in (None, "1"):
                for bearer in (False, True):
                    with self.subTest(route=case[0], bearer=bearer, version=version):
                        self._assert_accepted(case, bearer=bearer, version=version)

    def test_unsupported_or_malformed_versions_rejected_before_database_access(self):
        versions = (
            "2", "3", "0", "01", "1.0", "+1", "-1", "v1", "", " 1", "1 ",
            "\t1", "1\t", "1\n", "1\r\n folded", "1\x00", "１",
            "1,1", "1, 1", "1,2", "2,1", "1" * 1025,
        )
        for case in self._cases():
            for version in versions:
                with self.subTest(route=case[0], version=version):
                    before = self._state()
                    with self.assertNumQueries(0):
                        response = self._post(case, version=version)
                    self.assertEqual(response.status_code, 400, response.content)
                    self.assertEqual(response.json(), {"error": "Unsupported HMAC version"})
                    self.assertEqual(self._state(), before)

    def test_valid_v2_macs_remain_disabled_on_all_routes(self):
        for case in self._cases():
            with self.subTest(route=case[0]):
                path = reverse(f"ingest:{case[0]}")
                body = json.dumps(case[1]).encode()
                headers = {
                    "X-HMAC-Version": "2",
                    "X-Agent-Id": self.agent.agent_id,
                    "X-Timestamp": str(int(time.time())),
                    "X-Nonce": "a" * 64,
                    "X-Delivery-Id": "123e4567-e89b-42d3-a456-426614174000",
                    "X-API-Key": self.api_key_value,
                }
                headers["X-Signature"] = sign_v2(
                    secret=self.agent_secret, method="POST", path=path,
                    headers=headers.items(), body=body,
                )
                before = self._state()
                with self.assertNumQueries(0):
                    response = self.client.post(
                        path, data=body, content_type="application/json", headers=headers,
                    )
                self.assertEqual(response.status_code, 400, response.content)
                self.assertEqual(self._state(), before)

    def test_duplicate_version_headers_rejected_on_all_routes(self):
        for case in self._cases():
            path = reverse(f"ingest:{case[0]}")
            body = json.dumps(case[1]).encode()
            for first, second in ((b"1", b"1"), (b"1", b"2"), (b"2", b"1"), (b"", b"1")):
                with self.subTest(route=case[0], versions=(first, second)):
                    request = ASGIRequest({
                        "type": "http", "method": "POST", "path": path,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"content-length", str(len(body)).encode()),
                            (b"x-api-key", self.api_key_value.encode()),
                            (b"x-agent-id", self.agent.agent_id.encode()),
                            (b"x-timestamp", str(int(time.time())).encode()),
                            (b"x-signature", hmac.new(
                                self.agent_secret.encode(), body, hashlib.sha256,
                            ).hexdigest().encode()),
                            (b"x-hmac-version", first), (b"X-HMAC-Version", second),
                        ],
                    }, BytesIO(body))
                    before = self._state()
                    with self.assertNumQueries(0):
                        response = resolve(path).func(request)
                    self.assertEqual(response.status_code, 400, response.content)
                    self.assertEqual(self._state(), before)

    def test_explicit_v1_preserves_signature_and_ingestion_permission_checks(self):
        for case in self._cases():
            with self.subTest(route=case[0], check="signature"):
                self._assert_rejected(case, status=401, version="1", signature="0" * 64)
        self.api_key.can_ingest = False
        self.api_key.save(update_fields=["can_ingest"])
        for case in self._cases():
            with self.subTest(route=case[0], check="permission"):
                self._assert_rejected(case, version="1")

    def test_revoked_ingestion_permission_on_all_routes(self):
        self.api_key.can_ingest = False
        self.api_key.save(update_fields=["can_ingest"])
        for case in self._cases():
            with self.subTest(route=case[0]):
                self._assert_rejected(case)

    def test_disallowed_sources_on_dedicated_and_generic_log_routes(self):
        self.api_key.allowed_sources = ["unrelated-source"]
        self.api_key.save(update_fields=["allowed_sources"])
        for case in self._log_cases():
            with self.subTest(route=case[0], payload=case[1]):
                self._assert_rejected(case)

    def test_allowed_sources_on_dedicated_and_generic_log_routes(self):
        for case in self._log_cases():
            source = case[1].get("source_type", case[0].removeprefix("ingest_"))
            with self.subTest(route=case[0], source=source):
                self.api_key.allowed_sources = [source]
                self.api_key.save(update_fields=["allowed_sources"])
                self._assert_accepted(case)

    def test_dedicated_routes_do_not_trust_body_source_type(self):
        self.api_key.allowed_sources = ["allowed-spoof"]
        self.api_key.save(update_fields=["allowed_sources"])
        for case in self._cases()[:4]:
            with self.subTest(route=case[0]):
                name, data, model, status = case
                self._assert_rejected((name, {**data, "source_type": "allowed-spoof"}, model, status))

    def test_inventory_is_not_restricted_by_log_sources(self):
        self.api_key.allowed_sources = ["nginx"]
        self.api_key.save(update_fields=["allowed_sources"])
        for case in self._cases()[-2:]:
            with self.subTest(route=case[0]):
                self._assert_accepted(case)

    def test_soft_deleted_organizations_on_all_routes(self):
        self.organization.delete()
        self.assertTrue(self.organization.is_active)
        for case in self._cases():
            with self.subTest(route=case[0]):
                self._assert_rejected(case)

    def test_inactive_organizations_on_all_routes(self):
        self.organization.is_active = False
        self.organization.save(update_fields=["is_active"])
        for case in self._cases():
            with self.subTest(route=case[0]):
                self._assert_rejected(case)

    def test_revoked_api_keys_on_all_routes(self):
        self.api_key.is_active = False
        self.api_key.save(update_fields=["is_active"])
        for case in self._cases():
            with self.subTest(route=case[0]):
                self._assert_rejected(case, status=401)

    def test_soft_deleted_api_keys_on_all_routes(self):
        self.api_key.delete()
        for case in self._cases():
            with self.subTest(route=case[0]):
                self._assert_rejected(case, status=401)

    def test_expired_api_keys_on_all_routes(self):
        self.api_key.expires_at = self.old_activity
        self.api_key.save(update_fields=["expires_at"])
        for case in self._cases():
            with self.subTest(route=case[0]):
                self._assert_rejected(case, status=401)

    def test_inactive_agents_on_all_routes(self):
        self.agent.is_active = False
        self.agent.save(update_fields=["is_active"])
        for case in self._cases():
            with self.subTest(route=case[0]):
                self._assert_rejected(case)

    def test_soft_deleted_agents_on_all_routes(self):
        self.agent.delete()
        for case in self._cases():
            with self.subTest(route=case[0]):
                self._assert_rejected(case)

    def test_foreign_agents_with_valid_signatures_on_all_routes(self):
        for case in self._cases():
            with self.subTest(route=case[0]):
                self._assert_rejected(case, agent=self.foreign_agent, secret=self.foreign_secret)

    def test_payload_cannot_redirect_writes_to_another_tenant(self):
        for name, data, model, status in self._cases():
            with self.subTest(route=name):
                data = {**data, "organization": str(self.other_org.pk), "organization_id": str(self.other_org.pk)}
                self._assert_accepted((name, data, model, status))
        for model in self.record_models:
            self.assertFalse(model.objects.filter(organization=self.other_org).exists())

    def test_invalid_signatures_on_all_routes(self):
        for case in self._cases():
            with self.subTest(route=case[0]):
                self._assert_rejected(case, status=401, signature="0" * 64)

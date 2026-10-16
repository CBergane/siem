from unittest import mock

from django.contrib import admin
from django.contrib.auth import get_user_model
from django.test import RequestFactory, TestCase
from django.urls import reverse
from django.utils import timezone

from apps.organizations.models import Agent, APIKey, Organization, OrganizationMember


class MembershipPermissionPersistenceTests(TestCase):
    permission_fields = (
        "can_manage_users",
        "can_manage_api_keys",
        "can_create_alerts",
        "can_export_data",
    )

    @classmethod
    def setUpTestData(cls):
        cls.user = get_user_model().objects.create_user(
            username="member", email="member@example.com"
        )
        cls.org = Organization.objects.create(name="Alpha", slug="alpha")
        cls.membership = OrganizationMember.objects.create(
            organization=cls.org, user=cls.user, role="owner"
        )

    def assert_permissions(self, member, expected):
        self.assertEqual(
            tuple(getattr(member, field) for field in self.permission_fields), expected
        )
        member.refresh_from_db()
        self.assertEqual(
            tuple(getattr(member, field) for field in self.permission_fields), expected
        )

    def test_new_memberships_receive_role_defaults(self):
        defaults = {
            "owner": (True, True, True, True),
            "admin": (True, True, True, True),
            "analyst": (False, False, True, True),
            "readonly": (False, False, False, False),
        }
        for role, expected in defaults.items():
            with self.subTest(role=role):
                org = Organization.objects.create(name=role, slug=role)
                member = OrganizationMember.objects.create(
                    organization=org, user=self.user, role=role
                )
                self.assert_permissions(member, expected)

    def test_saving_existing_membership_preserves_stored_restrictions(self):
        # Reproduce an existing restriction without invoking the faulty save().
        OrganizationMember.objects.filter(pk=self.membership.pk).update(
            can_manage_users=False, can_create_alerts=False
        )
        self.membership.refresh_from_db()
        self.membership.save()
        self.assert_permissions(self.membership, (False, True, False, True))

    def test_explicit_revocations_survive_subsequent_saves(self):
        for role in ("owner", "admin", "analyst", "readonly"):
            with self.subTest(role=role):
                self.membership.role = role
                for field in self.permission_fields:
                    setattr(self.membership, field, False)
                self.membership.save()
                self.assert_permissions(self.membership, (False, False, False, False))
                self.membership.save()
                self.assert_permissions(self.membership, (False, False, False, False))

    def test_partial_update_preserves_permissions_in_memory_and_database(self):
        OrganizationMember.objects.filter(pk=self.membership.pk).update(
            can_manage_api_keys=False, can_export_data=False
        )
        self.membership.refresh_from_db()
        self.membership.is_active = False
        self.membership.save(update_fields=["is_active"])
        self.assert_permissions(self.membership, (True, False, True, False))
        self.assertFalse(self.membership.is_active)
        self.membership.can_manage_users = False
        self.membership.can_create_alerts = False
        self.membership.save(update_fields=["can_manage_users", "can_create_alerts"])
        self.assert_permissions(self.membership, (False, False, False, False))

    def test_role_changes_preserve_explicit_permissions(self):
        for previous_role in ("owner", "admin", "analyst", "readonly"):
            for next_role in ("owner", "admin", "analyst", "readonly"):
                with self.subTest(previous_role=previous_role, next_role=next_role):
                    OrganizationMember.objects.filter(pk=self.membership.pk).update(
                        role=previous_role,
                        can_manage_users=True,
                        can_manage_api_keys=False,
                        can_create_alerts=False,
                        can_export_data=True,
                    )
                    self.membership.refresh_from_db()
                    self.membership.role = next_role
                    self.membership.save()
                    self.assertEqual(self.membership.role, next_role)
                    self.assert_permissions(self.membership, (True, False, False, True))
                    self.assertEqual(self.membership.role, next_role)
                    self.membership.role = previous_role
                    self.membership.save(update_fields=["role"])
                    self.assert_permissions(self.membership, (True, False, False, True))
                    self.assertEqual(self.membership.role, previous_role)

    def test_admin_form_saves_explicit_revocations(self):
        request = RequestFactory().get("/admin/organizations/organizationmember/")
        request.user = get_user_model()(is_staff=True, is_superuser=True)
        model_admin = admin.site._registry[OrganizationMember]
        form_class = model_admin.get_form(request, self.membership)
        form = form_class(
            data={
                "organization": str(self.org.pk),
                "user": str(self.user.pk),
                "role": "owner",
                "is_active": "on",
            },
            instance=self.membership,
        )
        self.assertTrue(form.is_valid(), form.errors)
        member = form.save(commit=False)
        model_admin.save_model(request, member, form, change=True)
        self.assert_permissions(member, (False, False, False, False))


class OrgSettingsTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user(
            email="owner@example.com",
            username="owner",
            password="password123",
        )
        self.org = Organization.objects.create(name="Alpha Org", slug="alpha-org")
        self.member = OrganizationMember.objects.create(
            organization=self.org,
            user=self.user,
            role="owner",
            is_active=True,
        )

    @mock.patch.object(APIKey, "generate_key", return_value="frc_test_key_1234567890")
    def test_api_key_shown_once(self, _mock_key):
        self.client.force_login(self.user)
        response = self.client.post(
            f"/org/settings/keys/?org={self.org.slug}",
            {"action": "create", "name": "Test Key"},
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "frc_test_key_1234567890")

        response = self.client.get(f"/org/settings/keys/?org={self.org.slug}")
        self.assertNotContains(response, "frc_test_key_1234567890")

    def test_non_owner_cannot_create_key(self):
        viewer = get_user_model().objects.create_user(
            email="viewer@example.com",
            username="viewer",
            password="password123",
        )
        OrganizationMember.objects.create(
            organization=self.org,
            user=viewer,
            role="analyst",
            is_active=True,
        )
        self.client.force_login(viewer)
        response = self.client.post(
            f"/org/settings/keys/?org={self.org.slug}",
            {"action": "create", "name": "Nope"},
        )
        self.assertEqual(response.status_code, 403)

    def test_agent_secret_shown_once(self):
        self.client.force_login(self.user)
        response = self.client.post(
            f"/org/settings/agents/?org={self.org.slug}",
            {"action": "create", "agent_id": "agent-1", "metadata": "{}", "is_active": "1"},
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "FRC_AGENT_SECRET=")
        self.assertNotContains(response, "Agent management is coming soon")

        response = self.client.get(f"/org/settings/agents/?org={self.org.slug}")
        self.assertNotContains(response, "FRC_AGENT_SECRET=")

    def test_non_owner_cannot_create_agent(self):
        viewer = get_user_model().objects.create_user(
            email="viewer2@example.com",
            username="viewer2",
            password="password123",
        )
        OrganizationMember.objects.create(
            organization=self.org,
            user=viewer,
            role="readonly",
            is_active=True,
        )
        self.client.force_login(viewer)
        response = self.client.post(
            f"/org/settings/agents/?org={self.org.slug}",
            {"action": "create", "agent_id": "agent-2"},
        )
        self.assertEqual(response.status_code, 403)

    def test_non_owner_cannot_rotate_agent(self):
        agent = Agent(agent_id="agent-1", organization=self.org, is_active=True)
        agent.set_secret(Agent.generate_secret())
        agent.save()
        viewer = get_user_model().objects.create_user(
            email="viewer3@example.com",
            username="viewer3",
            password="password123",
        )
        OrganizationMember.objects.create(
            organization=self.org,
            user=viewer,
            role="readonly",
            is_active=True,
        )
        self.client.force_login(viewer)
        response = self.client.post(
            f"/org/settings/agents/?org={self.org.slug}",
            {"action": "rotate", "agent_id": agent.agent_id},
        )
        self.assertEqual(response.status_code, 403)


class OrganizationSettingsAuthorizationTests(TestCase):
    settings_pages = ("org_settings_keys", "org_settings_agents", "org_settings_install")
    roles = ("owner", "admin", "analyst", "readonly")

    @classmethod
    def setUpTestData(cls):
        cls.user = get_user_model().objects.create_user(
            username="settings-member", email="settings-member@example.com"
        )
        cls.other_user = get_user_model().objects.create_user(
            username="other-member", email="other-member@example.com"
        )
        cls.superuser = get_user_model().objects.create_superuser(
            username="operator", email="operator@example.com", password=None
        )
        cls.org = Organization.objects.create(name="Settings Alpha", slug="settings-alpha")
        cls.other_org = Organization.objects.create(name="Settings Beta", slug="settings-beta")
        cls.membership = OrganizationMember.objects.create(
            organization=cls.org, user=cls.user, role="owner"
        )
        cls.other_member = OrganizationMember.objects.create(
            organization=cls.org, user=cls.other_user, role="readonly"
        )
        cls.key = APIKey(organization=cls.org, name="Local key")
        cls.key.encrypt_key(APIKey.generate_key())
        cls.key.save()
        cls.other_key = APIKey(organization=cls.other_org, name="Foreign key")
        cls.other_key.encrypt_key(APIKey.generate_key())
        cls.other_key.save()
        cls.agent = Agent(organization=cls.org, agent_id="settings-local-agent")
        cls.agent.set_secret(Agent.generate_secret())
        cls.agent.save()
        cls.other_agent = Agent(organization=cls.other_org, agent_id="settings-foreign-agent")
        cls.other_agent.set_secret(Agent.generate_secret())
        cls.other_agent.save()

    def setUp(self):
        self.client.force_login(self.user)

    def _records(self):
        return [
            list(model.all_objects.order_by("pk").values())
            for model in (Organization, OrganizationMember, APIKey, Agent)
        ] + [list(get_user_model().objects.order_by("pk").values())]

    def _url(self, page, org):
        return f"{reverse(page)}?org={org.slug}"

    def _write_requests(self, org, key, agent):
        return (
            (self._url("org_settings_keys", org), {"action": "create", "name": "Denied key"}),
            (self._url("org_settings_keys", org), {"action": "toggle", "key_id": key.pk}),
            (self._url("org_settings_agents", org), {
                "action": "create", "agent_id": "denied-agent", "metadata": "{}", "is_active": "1"
            }),
            (self._url("org_settings_agents", org), {"action": "toggle", "agent_id": agent.agent_id}),
            (self._url("org_settings_agents", org), {"action": "rotate", "agent_id": agent.agent_id}),
        )

    def _assert_post_unchanged(self, url, data, status=403):
        before = self._records()
        session_before = dict(self.client.session)
        response = self.client.post(url, data)
        self.assertEqual(self._records(), before)
        self.assertEqual(dict(self.client.session), session_before)
        self.assertEqual(response.status_code, status)
        if status == 302:
            self.assertEqual(response["Location"], reverse("login"))

    def _assert_access_denied(self, org, key, agent, status=403):
        for page in self.settings_pages:
            with self.subTest(page=page):
                before = self._records()
                session_before = dict(self.client.session)
                response = self.client.get(self._url(page, org))
                self.assertEqual(self._records(), before)
                self.assertEqual(dict(self.client.session), session_before)
                self.assertEqual(response.status_code, status)
        for url, data in self._write_requests(org, key, agent):
            with self.subTest(url=url, action=data["action"]):
                self._assert_post_unchanged(url, data, status)

    def test_owner_and_admin_can_manage_keys_and_agents(self):
        for role in ("owner", "admin"):
            with self.subTest(role=role):
                self.membership.role = role
                self.membership.save(update_fields=["role"])
                key_url = self._url("org_settings_keys", self.org)
                response = self.client.post(key_url, {"action": "create", "name": role})
                self.assertRedirects(response, key_url, fetch_redirect_response=False)
                key = APIKey.objects.get(organization=self.org, name=role)
                self.assertTrue(key.verify_key(self.client.session["created_api_key"]["key"]))
                for active in (False, True):
                    response = self.client.post(key_url, {"action": "toggle", "key_id": key.pk})
                    self.assertEqual(response.status_code, 302)
                    key.refresh_from_db()
                    self.assertEqual(key.is_active, active)

                agent_url = self._url("org_settings_agents", self.org)
                response = self.client.post(agent_url, {
                    "action": "create", "agent_id": f"allowed-{role}",
                    "metadata": '{"hostname": "test-host"}', "is_active": "1",
                })
                self.assertRedirects(response, agent_url, fetch_redirect_response=False)
                agent = Agent.objects.get(organization=self.org, agent_id=f"allowed-{role}")
                self.assertEqual(agent.metadata, {"hostname": "test-host"})
                for active in (False, True):
                    response = self.client.post(agent_url, {"action": "toggle", "agent_id": agent.agent_id})
                    self.assertEqual(response.status_code, 302)
                    agent.refresh_from_db()
                    self.assertEqual(agent.is_active, active)
                old_secret = agent.get_secret()
                response = self.client.post(agent_url, {"action": "rotate", "agent_id": agent.agent_id})
                self.assertEqual(response.status_code, 302)
                agent.refresh_from_db()
                secret = self.client.session["created_agent_secret"]["secret"]
                self.assertNotEqual(secret, old_secret)
                self.assertTrue(agent.verify_secret(secret))

    def test_revoked_key_permission_denies_owner_and_admin_without_side_effects(self):
        for role in ("owner", "admin"):
            with self.subTest(role=role):
                self.membership.role = role
                self.membership.can_manage_api_keys = False
                self.membership.save()
                self.membership.save()
                for url, data in self._write_requests(self.org, self.key, self.agent)[:2]:
                    with self.subTest(action=data["action"]):
                        self._assert_post_unchanged(url, {**data, "can_manage_api_keys": "1", "role": "owner"})
                response = self.client.get(self._url("org_settings_keys", self.org))
                self.assertEqual(response.status_code, 200)
                self.assertFalse(response.context["can_manage"])
                self.membership.refresh_from_db()
                self.assertFalse(self.membership.can_manage_api_keys)

    def test_analyst_and_readonly_cannot_write_even_with_stale_permissions(self):
        for role in ("analyst", "readonly"):
            OrganizationMember.objects.filter(pk=self.membership.pk).update(role=role)
            for url, data in self._write_requests(self.org, self.key, self.agent):
                with self.subTest(role=role, action=data["action"], url=url):
                    self._assert_post_unchanged(url, data)

    def test_unrelated_revoked_flags_do_not_deny_existing_management_rights(self):
        for role in ("owner", "admin"):
            OrganizationMember.objects.filter(pk=self.membership.pk).update(
                role=role, can_manage_users=False, can_create_alerts=False, can_export_data=False
            )
            with self.subTest(role=role):
                response = self.client.post(self._url("org_settings_keys", self.org), {
                    "action": "create", "name": f"unrelated-{role}",
                })
                self.assertEqual(response.status_code, 302)
                self.assertTrue(APIKey.objects.filter(organization=self.org, name=f"unrelated-{role}").exists())

    def test_api_key_flag_does_not_change_existing_agent_management_policy(self):
        for role in ("owner", "admin"):
            OrganizationMember.objects.filter(pk=self.membership.pk).update(
                role=role, can_manage_api_keys=False, can_manage_users=False
            )
            with self.subTest(role=role):
                before = self.agent.secret_hash
                response = self.client.post(self._url("org_settings_agents", self.org), {
                    "action": "rotate", "agent_id": self.agent.agent_id,
                })
                self.assertEqual(response.status_code, 302)
                self.agent.refresh_from_db()
                self.assertNotEqual(self.agent.secret_hash, before)

    def test_inactive_memberships_cannot_read_or_write_settings(self):
        for role in self.roles:
            with self.subTest(role=role):
                OrganizationMember.objects.filter(pk=self.membership.pk).update(role=role, is_active=False)
                self._assert_access_denied(self.org, self.key, self.agent)
                for page in self.settings_pages:
                    self.assertEqual(self.client.get(reverse(page)).status_code, 403)

    def test_deleted_memberships_cannot_read_or_write_settings(self):
        self.membership.delete()
        for role in self.roles:
            with self.subTest(role=role):
                OrganizationMember.all_objects.filter(pk=self.membership.pk).update(role=role)
                self._assert_access_denied(self.org, self.key, self.agent)
                for page in self.settings_pages:
                    self.assertEqual(self.client.get(reverse(page)).status_code, 403)

    def test_selector_excludes_inactive_deleted_and_foreign_memberships(self):
        OrganizationMember.objects.create(organization=self.other_org, user=self.user, role="readonly")
        for label in ("Inactive", "Deleted", "Foreign"):
            org = Organization.objects.create(name=f"Hidden {label}", slug=f"hidden-{label.lower()}")
            if label != "Foreign":
                OrganizationMember.objects.create(
                    organization=org, user=self.user, role="owner", is_active=label != "Inactive"
                )
                if label == "Deleted":
                    OrganizationMember.objects.filter(organization=org).update(deleted_at=timezone.now())
        for page in self.settings_pages:
            with self.subTest(page=page):
                response = self.client.get(reverse(page))
                self.assertEqual(response.status_code, 200)
                self.assertEqual(set(response.context["orgs"]), {self.org, self.other_org})
                for label in ("Inactive", "Deleted", "Foreign"):
                    self.assertNotContains(response, f"Hidden {label}")

    def test_cross_tenant_access_is_denied_for_every_role(self):
        for role in self.roles:
            with self.subTest(role=role):
                OrganizationMember.objects.filter(pk=self.membership.pk).update(role=role)
                self._assert_access_denied(self.other_org, self.other_key, self.other_agent)

    def test_permissions_in_another_tenant_do_not_grant_local_rights(self):
        OrganizationMember.objects.create(organization=self.other_org, user=self.user, role="owner")
        self.membership.can_manage_api_keys = False
        self.membership.save()
        for url, data in self._write_requests(self.org, self.key, self.agent)[:2]:
            with self.subTest(action=data["action"]):
                self._assert_post_unchanged(url, data)
        OrganizationMember.objects.filter(pk=self.membership.pk).update(role="readonly")
        for url, data in self._write_requests(self.org, self.key, self.agent):
            with self.subTest(action=data["action"], url=url):
                self._assert_post_unchanged(url, data)

    def test_foreign_object_ids_are_not_modified_through_an_allowed_tenant(self):
        OrganizationMember.objects.create(organization=self.other_org, user=self.user, role="owner")
        for url, data in self._write_requests(self.org, self.other_key, self.other_agent):
            if data["action"] == "create":
                continue
            with self.subTest(action=data["action"], url=url):
                before = self._records()
                session_before = dict(self.client.session)
                response = self.client.post(url, data)
                self.assertEqual(response.status_code, 302)
                self.assertEqual(response["Location"], url)
                self.assertEqual(self._records(), before)
                self.assertEqual(dict(self.client.session), session_before)

    def test_anonymous_requests_cannot_read_or_write_settings(self):
        self.client.logout()
        self._assert_access_denied(self.org, self.key, self.agent, status=302)

    def test_get_requests_cannot_perform_management_actions(self):
        for url, data in self._write_requests(self.org, self.key, self.agent):
            with self.subTest(action=data["action"], url=url):
                before = self._records()
                response = self.client.get(url, {"org": self.org.slug, **data})
                self.assertEqual(response.status_code, 200)
                self.assertEqual(self._records(), before)

    def test_all_active_roles_can_read_only_their_tenant_metadata(self):
        for role in self.roles:
            OrganizationMember.objects.filter(pk=self.membership.pk).update(role=role)
            for page in self.settings_pages:
                with self.subTest(role=role, page=page):
                    response = self.client.get(self._url(page, self.org))
                    self.assertContains(response, self.org.name)
                    self.assertNotContains(response, self.other_org.name)
                    self.assertNotContains(response, self.other_key.name)
                    self.assertNotContains(response, self.other_agent.agent_id)

    def test_pending_api_key_is_not_revealed_after_revocation_or_demotion(self):
        for role, permitted in (("owner", False), ("admin", False), ("analyst", True), ("readonly", True)):
            with self.subTest(role=role, can_manage_api_keys=permitted):
                OrganizationMember.objects.filter(pk=self.membership.pk).update(role="owner", can_manage_api_keys=True)
                url = self._url("org_settings_keys", self.org)
                self.assertEqual(self.client.post(url, {"action": "create"}).status_code, 302)
                secret = self.client.session["created_api_key"]["key"]
                OrganizationMember.objects.filter(pk=self.membership.pk).update(role=role, can_manage_api_keys=permitted)
                response = self.client.get(url)
                self.assertEqual(response.status_code, 200)
                self.assertFalse(secret in response.content.decode(), "Pending API key disclosed after management revocation")
                self.assertIsNone(response.context["created_key"])

    def test_pending_agent_secret_is_not_revealed_after_demotion(self):
        for role in ("analyst", "readonly"):
            with self.subTest(role=role):
                OrganizationMember.objects.filter(pk=self.membership.pk).update(role="owner")
                url = self._url("org_settings_agents", self.org)
                self.assertEqual(self.client.post(url, {"action": "create", "agent_id": f"pending-{role}"}).status_code, 302)
                secret = self.client.session["created_agent_secret"]["secret"]
                OrganizationMember.objects.filter(pk=self.membership.pk).update(role=role)
                response = self.client.get(url)
                self.assertEqual(response.status_code, 200)
                self.assertFalse(secret in response.content.decode(), "Pending agent secret disclosed after demotion")
                self.assertIsNone(response.context["created_agent_secret"])

    def test_submitted_privileges_and_tenant_cannot_override_server_authorization(self):
        for role in self.roles:
            OrganizationMember.objects.filter(pk=self.membership.pk).update(role=role)
            privileges = {
                "organization": str(self.other_org.pk), "org": self.other_org.slug,
                "member_id": str(self.other_member.pk), "user_id": self.other_user.pk,
                "role": "owner", "can_manage_users": "1", "can_manage_api_keys": "1",
                "is_superuser": "1", "log_retention_days": "1",
            }
            for page, data in (
                ("org_settings_keys", {"action": "create", "name": f"injection-{role}"}),
                ("org_settings_agents", {"action": "create", "agent_id": f"injection-{role}"}),
            ):
                with self.subTest(role=role, page=page):
                    url = self._url(page, self.org)
                    if role in ("analyst", "readonly"):
                        self._assert_post_unchanged(url, {**data, **privileges})
                    else:
                        before = self._records()
                        response = self.client.post(url, {**data, **privileges})
                        self.assertEqual(response.status_code, 302)
                        self.assertEqual(self._records()[:2], before[:2])
                        self.assertEqual(self._records()[-1], before[-1])
                        model = APIKey if page == "org_settings_keys" else Agent
                        lookup = {"name": data["name"]} if model == APIKey else {"agent_id": data["agent_id"]}
                        self.assertEqual(model.objects.get(**lookup).organization, self.org)
            for target in (self.membership, self.other_member):
                for page in ("org_settings_keys", "org_settings_agents"):
                    with self.subTest(role=role, target=target.pk, page=page):
                        before = self._records()
                        response = self.client.post(self._url(page, self.org), {
                            **privileges, "member_id": str(target.pk), "action": "update_member",
                        })
                        self.assertEqual(response.status_code, 302 if role in ("owner", "admin") else 403)
                        self.assertEqual(self._records(), before)

    def test_tenant_management_requires_a_global_superuser(self):
        for role in (*self.roles, None):
            if role is None:
                self.client.logout()
            else:
                OrganizationMember.objects.filter(pk=self.membership.pk).update(role=role)
            with self.subTest(role=role):
                for url in (reverse("super_tenants"), reverse("super_tenant_detail", args=[self.org.slug])):
                    self.assertEqual(self.client.get(url).status_code, 403)
                    self._assert_post_unchanged(url, {
                        "slug": self.org.slug, "subscription_tier": "enterprise", "is_active": "0",
                        "member_id": str(self.other_member.pk), "role": "owner", "can_manage_users": "1",
                    })

    def test_existing_global_superuser_access_is_preserved(self):
        self.client.force_login(self.superuser)
        for page in self.settings_pages:
            self.assertEqual(self.client.get(self._url(page, self.other_org)).status_code, 200)
        response = self.client.post(self._url("org_settings_keys", self.other_org), {
            "action": "create", "name": "Operator key",
        })
        self.assertEqual(response.status_code, 302)
        self.assertTrue(APIKey.objects.filter(organization=self.other_org, name="Operator key").exists())
        response = self.client.post(self._url("org_settings_agents", self.other_org), {
            "action": "rotate", "agent_id": self.other_agent.agent_id,
        })
        self.assertEqual(response.status_code, 302)
        self.other_agent.refresh_from_db()
        self.assertTrue(self.other_agent.verify_secret(self.client.session["created_agent_secret"]["secret"]))
        response = self.client.post(reverse("super_tenants"), {
            "slug": self.other_org.slug, "subscription_tier": "enterprise", "is_active": "0",
        })
        self.assertEqual(response.status_code, 302)
        self.other_org.refresh_from_db()
        self.assertEqual(self.other_org.subscription_tier, "enterprise")
        self.assertFalse(self.other_org.is_active)

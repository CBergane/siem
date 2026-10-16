from unittest import mock

from django.contrib import admin
from django.contrib.auth import get_user_model
from django.test import RequestFactory, TestCase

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

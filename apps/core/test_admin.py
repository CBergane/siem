from django.contrib.admin.models import LogEntry
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from apps.alerts.models import AlertHistory, AlertRule, NotificationChannel
from apps.core.models import JoinRequest
from apps.logs.models import InventorySnapshot, SecurityLog
from apps.organizations.models import APIKey, Organization, OrganizationMember


@override_settings(ENABLE_GEO_LOOKUP=False)
class AdminAuthorizationTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        User = get_user_model()
        cls.regular = User.objects.create_user(username="audit-regular", email="admin-audit-regular@example.com")
        cls.owner = User.objects.create_user(
            username="audit-owner", email="admin-audit-owner@example.com", password="Audit-login-test-123!"
        )
        cls.staff = User.objects.create_user(
            username="audit-staff", email="admin-audit-staff@example.com", is_staff=True
        )
        cls.superuser = User.objects.create_superuser(
            username="audit-platform", email="admin-audit-platform@example.com", password=None
        )
        cls.foreign_user = User.objects.create_user(username="audit-foreign", email="admin-audit-foreign@example.com")
        cls.org = Organization.objects.create(name="Audit own tenant", slug="audit-own")
        cls.foreign_org = Organization.objects.create(
            name="Audit foreign tenant", slug="audit-foreign", slack_webhook_url="https://example.com/audit-secret"
        )
        cls.membership = OrganizationMember.objects.create(
            organization=cls.org, user=cls.owner, role="owner"
        )
        cls.foreign_member = OrganizationMember.objects.create(
            organization=cls.foreign_org, user=cls.foreign_user, role="owner"
        )
        cls.key = APIKey(organization=cls.foreign_org, name="Audit foreign key")
        cls.key.encrypt_key("frc_audit_foreign_key_test_only")
        cls.key.save()
        cls.channel = NotificationChannel.objects.create(
            organization=cls.foreign_org, name="Audit foreign channel", channel_type="email",
            config={"emails": ["audit-private@example.com"]}, created_by=cls.foreign_user,
        )
        cls.rule = AlertRule.objects.create(
            organization=cls.foreign_org, name="Audit foreign rule", created_by=cls.foreign_user
        )
        cls.history = AlertHistory.objects.create(
            organization=cls.foreign_org, alert_rule=cls.rule, event_count=1
        )
        cls.log = SecurityLog.objects.create(
            organization=cls.foreign_org, source_type="nginx", source_host="audit-foreign-host",
            timestamp=timezone.now(), src_ip="192.0.2.1", action="deny", severity="high", raw_log="audit-private-log",
        )
        cls.inventory = InventorySnapshot.objects.create(
            organization=cls.foreign_org, source_host="audit-foreign-host", timestamp=timezone.now(),
            payload={"hostname": "audit-private-host"},
        )
        cls.join_request = JoinRequest.objects.create(email="audit-private-join@example.com")
        cls.records = (
            cls.foreign_org, cls.foreign_member, cls.key, cls.channel, cls.rule,
            cls.history, cls.log, cls.inventory, cls.join_request, cls.foreign_user,
        )

    def _url(self, obj, view):
        opts = obj._meta
        args = [obj.pk] if view in ("change", "delete", "history") else []
        return reverse(f"admin:{opts.app_label}_{opts.model_name}_{view}", args=args)

    def _snapshot(self):
        User = get_user_model()
        models = [type(obj) for obj in self.records]
        models += [User.groups.through, User.user_permissions.through, LogEntry]
        return [list(model._base_manager.order_by("pk").values()) for model in models]

    def _assert_records_denied(self, status):
        before = self._snapshot()
        for obj in self.records:
            data = {
                "name": "Unauthorized edit", "organization": str(self.org.pk),
                "user": self.owner.pk, "role": "owner", "is_staff": "on", "is_superuser": "on",
            }
            for view in ("changelist", "add", "change", "delete", "history"):
                with self.subTest(model=obj._meta.label, method="GET", view=view):
                    response = self.client.get(self._url(obj, view), {"_popup": "1"})
                    self.assertEqual(response.status_code, status)
                    if status == 302:
                        self.assertTrue(response["Location"].startswith(reverse("admin:login") + "?next="))
            for view in ("add", "change", "delete", "changelist"):
                with self.subTest(model=obj._meta.label, method="POST", view=view):
                    response = self.client.post(self._url(obj, view), {
                        **data, "post": "yes", "action": "delete_selected",
                        "_selected_action": [str(obj.pk)], "select_across": "1",
                    })
                    self.assertEqual(response.status_code, status)
        for user in (self.owner, self.staff):
            response = self.client.post(self._url(user, "change"), {
                "email": user.email, "is_active": "on", "is_staff": "on", "is_superuser": "on",
            })
            self.assertEqual(response.status_code, status)
            password_url = reverse("admin:auth_user_password_change", args=[user.pk])
            self.assertEqual(self.client.get(password_url).status_code, status)
            response = self.client.post(password_url, {
                "password1": "Unauthorized-password-123!", "password2": "Unauthorized-password-123!",
            })
            self.assertEqual(response.status_code, status)
        response = self.client.get(reverse("admin:autocomplete"), {
            "app_label": "organizations", "model_name": "apikey", "field_name": "organization",
        })
        self.assertEqual(response.status_code, status)
        self.assertEqual(self._snapshot(), before)

    def test_anonymous_and_regular_users_cannot_access_admin_records(self):
        for user in (None, self.regular):
            with self.subTest(user=user):
                if user:
                    self.client.force_login(user)
                self.assertEqual(self.client.get(reverse("admin:index")).status_code, 302)
                self._assert_records_denied(302)

    def test_organization_roles_and_django_permissions_do_not_replace_staff_status(self):
        for role in ("owner", "admin"):
            self.membership.role = role
            self.membership.save(update_fields=["role"])
            self.client.force_login(self.owner)
            with self.subTest(role=role):
                self._assert_records_denied(302)
        self.owner.user_permissions.set(Permission.objects.all())
        self._assert_records_denied(302)

    def test_admin_login_rejects_nonstaff_organization_managers(self):
        for role in ("owner", "admin"):
            self.membership.role = role
            self.membership.save(update_fields=["role"])
            with self.subTest(role=role):
                response = self.client.post(reverse("admin:login"), {
                    "username": self.owner.email, "password": "Audit-login-test-123!",
                    "next": reverse("admin:index"),
                })
                self.assertEqual(response.status_code, 200)
                self.assertTrue(response.context["form"].errors)
                self.assertNotIn("_auth_user_id", self.client.session)

    def test_staff_without_model_permissions_cannot_access_records(self):
        self.client.force_login(self.staff)
        response = self.client.get(reverse("admin:index"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["available_apps"], [])
        self._assert_records_denied(403)
        self.owner.is_staff = True
        self.owner.save(update_fields=["is_staff"])
        self.client.force_login(self.owner)
        self._assert_records_denied(403)

    def test_inactive_staff_superuser_cannot_access_admin(self):
        self.superuser.is_active = False
        self.superuser.save(update_fields=["is_active"])
        self.client.force_login(self.superuser)
        self._assert_records_denied(302)

    def test_view_only_staff_cannot_write_or_bulk_delete(self):
        self.staff.user_permissions.add(Permission.objects.get(
            content_type__app_label="organizations", codename="view_apikey"
        ), Permission.objects.get(
            content_type__app_label="users", codename="view_user"
        ))
        self.client.force_login(self.staff)
        before = self._snapshot()
        # Django model grants are global; this staff member has no tenant membership.
        response = self.client.get(self._url(self.key, "change"))
        self.assertContains(response, self.key.key_hash)
        for view in ("add", "change", "delete"):
            with self.subTest(view=view):
                self.assertEqual(self.client.post(self._url(self.key, view), {
                    "name": "Denied", "organization": str(self.org.pk), "post": "yes",
                }).status_code, 403)
        response = self.client.post(self._url(self.key, "changelist"), {
            "action": "delete_selected", "_selected_action": [str(self.key.pk)], "post": "yes",
        })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.get(self._url(self.staff, "change")).status_code, 200)
        self.assertEqual(self.client.post(self._url(self.staff, "change"), {
            "email": self.staff.email, "is_superuser": "on",
        }).status_code, 403)
        password_url = reverse("admin:auth_user_password_change", args=[self.staff.pk])
        self.assertEqual(self.client.get(password_url).status_code, 403)
        self.assertEqual(self.client.post(password_url, {
            "password1": "Unauthorized-password-123!", "password2": "Unauthorized-password-123!",
        }).status_code, 403)
        self.assertEqual(self._snapshot(), before)
        self.assertEqual(self.client.get(self._url(self.channel, "change")).status_code, 403)

    def test_explicit_staff_change_permission_applies_across_tenants(self):
        OrganizationMember.objects.create(organization=self.org, user=self.staff, role="admin")
        self.staff.user_permissions.add(Permission.objects.get(
            content_type__app_label="organizations", codename="change_apikey"
        ))
        self.client.force_login(self.staff)
        response = self.client.get(self._url(self.key, "change"))
        self.assertContains(response, self.key.key_hash)
        self.assertEqual(set(response.context["adminform"].form.fields["organization"].queryset), {
            self.org, self.foreign_org,
        })
        response = self.client.post(self._url(self.key, "change"), {
            "organization": str(self.org.pk), "name": "Delegated platform edit", "key_prefix": self.key.key_prefix,
            "key_hash": self.key.key_hash, "allowed_sources": '["nginx"]', "can_ingest": "on",
            "rate_limit": "1000/hour", "total_requests": "0", "is_active": "on", "_save": "Save",
        })
        self.assertEqual(response.status_code, 302)
        self.key.refresh_from_db()
        self.assertEqual(self.key.organization, self.org)
        self.assertEqual(self.key.name, "Delegated platform edit")
        self.assertEqual(self.client.post(self._url(self.key, "delete"), {"post": "yes"}).status_code, 403)

    def test_user_change_permission_is_equivalent_to_platform_privileges(self):
        self.staff.user_permissions.add(Permission.objects.get(
            content_type__app_label="users", codename="change_user"
        ))
        self.client.force_login(self.staff)
        response = self.client.post(self._url(self.staff, "change"), {
            "email": self.staff.email, "is_active": "on", "is_staff": "on", "is_superuser": "on",
            "timezone": "UTC", "language": "en", "theme": "dark",
            "date_joined_0": "2026-10-17", "date_joined_1": "12:00:00", "_save": "Save",
        })
        self.assertEqual(response.status_code, 302)
        self.staff.refresh_from_db()
        self.assertTrue(self.staff.is_superuser)

    def test_superuser_can_read_foreign_records_and_use_global_relationships(self):
        self.client.force_login(self.superuser)
        for obj in self.records:
            for view in ("changelist", "add", "change", "delete", "history"):
                with self.subTest(model=obj._meta.label, view=view):
                    self.assertEqual(self.client.get(self._url(obj, view)).status_code, 200)
        response = self.client.get(self._url(self.key, "change"))
        self.assertContains(response, self.key.key_hash)
        choices = response.context["adminform"].form.fields["organization"].queryset
        self.assertEqual(set(choices), {self.org, self.foreign_org})
        self.assertEqual(self.client.get(reverse(
            "admin:auth_user_password_change", args=[self.foreign_user.pk]
        )).status_code, 200)

    def test_superuser_can_reassign_delete_and_bulk_delete_foreign_keys(self):
        self.client.force_login(self.superuser)
        response = self.client.post(self._url(self.key, "change"), {
            "organization": str(self.org.pk), "name": "Platform edit", "key_prefix": self.key.key_prefix,
            "key_hash": self.key.key_hash, "allowed_sources": '["nginx"]', "can_ingest": "on",
            "rate_limit": "1000/hour", "total_requests": "0", "is_active": "on", "_save": "Save",
        })
        self.assertEqual(response.status_code, 302)
        self.key.refresh_from_db()
        self.assertEqual(self.key.organization, self.org)
        self.assertEqual(self.key.name, "Platform edit")
        response = self.client.post(self._url(self.key, "delete"), {"post": "yes"})
        self.assertEqual(response.status_code, 302)
        self.assertFalse(APIKey.objects.filter(pk=self.key.pk).exists())
        self.key.organization = self.foreign_org
        self.key.deleted_at = None
        self.key.save(update_fields=["organization", "deleted_at"])
        own_key = APIKey.objects.create(
            organization=self.org, name="Audit own bulk key", key_prefix="audit-bulk", key_hash="test-only"
        )
        response = self.client.post(self._url(self.key, "changelist"), {
            "action": "delete_selected", "_selected_action": [str(self.key.pk), str(own_key.pk)], "post": "yes",
        })
        self.assertEqual(response.status_code, 302)
        self.assertFalse(APIKey.all_objects.filter(pk__in=[self.key.pk, own_key.pk]).exists())

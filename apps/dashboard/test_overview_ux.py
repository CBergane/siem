"""Synthetic fixtures only. Presentation checks preserve existing query semantics."""
from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from apps.logs.models import SecurityLog, ServerAlias
from apps.organizations.models import Organization, OrganizationMember


class DashboardUXFixture(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = get_user_model().objects.create_user(
            username="ux-readonly", email="ux@example.invalid", password="synthetic-test-only"
        )
        cls.org = Organization.objects.create(name="Synthetic UX", slug="synthetic-ux")
        cls.other_org = Organization.objects.create(name="Other synthetic UX", slug="other-synthetic-ux")
        OrganizationMember.objects.create(organization=cls.org, user=cls.user, role="readonly")
        cls.host = "synthetic edge & api"
        ServerAlias.objects.create(organization=cls.org, original_hostname=cls.host,
                                   display_name="Synthetic edge", created_by=cls.user)

    def setUp(self):
        self.client.force_login(self.user)

    def event(self, **overrides):
        values = dict(organization=self.org, source_type="nginx", source_host=self.host,
                      timestamp=timezone.now() - timedelta(minutes=5), src_ip="192.0.2.10",
                      action="allow", severity="low", raw_log="Synthetic UX fixture",
                      metadata={"synthetic": True}, geo_enriched=True)
        values.update(overrides)
        return SecurityLog.objects.create(**values)

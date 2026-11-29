"""Exercise the real settings module without connecting to a database."""
import os
import runpy
import secrets
from pathlib import Path
from unittest import TestCase, mock

from django.core.exceptions import ImproperlyConfigured


class DatabaseConfigurationTests(TestCase):
    def settings(self, **overrides):
        values = {
            "SECRET_KEY": secrets.token_hex(32),
            "WEBHOOK_ENCRYPTION_KEY": secrets.token_hex(32),
            "DATABASE_URL": "postgresql://unwanted_owner@wrong-host/wrong-database",
            **overrides,
        }
        with mock.patch.dict(os.environ, values, clear=True), mock.patch("environ.Env.read_env"):
            return runpy.run_path(str(Path(__file__).with_name("settings.py")))["DATABASES"]["default"]

    def test_compose_components_override_stale_database_url(self):
        password = secrets.token_urlsafe(32) + ":/@%"
        database = self.settings(DB_HOST="postgres", DB_NAME="synthetic", DB_USER="siem_app_runtime", DB_PASSWORD=password)
        self.assertEqual(database["USER"], "siem_app_runtime")
        self.assertEqual(database["HOST"], "postgres")
        self.assertTrue(database["PASSWORD"] == password)
        self.assertEqual(database["NAME"], "synthetic")

    def test_missing_component_credentials_fail_closed(self):
        with self.assertRaises(ImproperlyConfigured):
            self.settings(DB_HOST="postgres", DB_NAME="synthetic", DB_USER="siem_app_runtime")

    def test_non_compose_database_url_remains_supported(self):
        database = self.settings()
        self.assertEqual(database["USER"], "unwanted_owner")
        self.assertEqual(database["HOST"], "wrong-host")

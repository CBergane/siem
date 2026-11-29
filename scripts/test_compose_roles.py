"""Credential boundaries in the actual Compose document (requires Compose's PyYAML)."""
from pathlib import Path
import os
import secrets
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parent.parent


class ComposeRoleTests(unittest.TestCase):
    def setUp(self):
        self.services = yaml.safe_load((ROOT / "podman-compose.yaml").read_text())["services"]

    def test_runtime_services_receive_only_runtime_database_credentials(self):
        for name in ("web", "celery-worker", "celery-beat"):
            with self.subTest(service=name):
                service = self.services[name]
                self.assertNotIn("env_file", service)
                env = service["environment"]
                self.assertEqual(env["DB_USER"], "siem_app_runtime")
                self.assertIn("POSTGRES_RUNTIME_PASSWORD", env["DB_PASSWORD"])
                self.assertNotIn("DATABASE_URL", env)
                self.assertFalse(any(key.startswith("POSTGRES_") for key in env))
                self.assertNotIn("POSTGRES_MIGRATOR_PASSWORD", str(env))
                self.assertNotIn("${POSTGRES_PASSWORD", str(env))
                self.assertIn("scripts/start-runtime.sh", service["command"])

    def test_migrations_are_an_explicit_separate_service(self):
        service = self.services.get("migrate", {})
        self.assertEqual(service.get("profiles"), ["tools"])
        self.assertNotIn("env_file", service)
        env = service.get("environment", {})
        self.assertEqual(env.get("DB_USER"), "siem_migrator")
        self.assertIn("POSTGRES_MIGRATOR_PASSWORD", env.get("DB_PASSWORD", ""))
        self.assertNotIn("POSTGRES_RUNTIME_PASSWORD", str(env))
        self.assertNotIn("${POSTGRES_PASSWORD", str(env))

    def test_postgres_has_no_published_ports_or_application_data_mounts(self):
        postgres = self.services["postgres"]
        self.assertNotIn("ports", postgres)
        self.assertEqual(postgres["environment"]["POSTGRES_USER"], "siem_bootstrap")
        self.assertEqual(postgres["volumes"], ["postgres_data:/var/lib/postgresql/data"])


class InitializationInputTests(unittest.TestCase):
    def test_credentials_are_distinct_and_checked_before_sql(self):
        with tempfile.TemporaryDirectory(prefix="siem-init-input-") as directory:
            marker = Path(directory) / "called"
            fake = Path(directory) / "psql"
            fake.write_text('#!/bin/sh\ncat >/dev/null\ntouch "$TEST_MARKER"\n')
            fake.chmod(0o700)
            values = {**os.environ, "PATH": directory + os.pathsep + os.environ["PATH"],
                "TEST_MARKER": str(marker), "POSTGRES_USER": "siem_bootstrap", "POSTGRES_DB": "synthetic",
                **{key: secrets.token_urlsafe(32) for key in
                   ("POSTGRES_PASSWORD", "POSTGRES_MIGRATOR_PASSWORD", "POSTGRES_RUNTIME_PASSWORD")}}
            for override in ({"POSTGRES_RUNTIME_PASSWORD": values["POSTGRES_PASSWORD"]},
                             {"POSTGRES_MIGRATOR_PASSWORD": ""}, {"POSTGRES_USER": "other"},
                             {"POSTGRES_DB": "postgres"}):
                result = subprocess.run(["sh", str(ROOT / "scripts/init-postgres-roles.sh")],
                    env=values | override, capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(marker.exists())
                self.assertFalse(any(values[key] in result.stdout + result.stderr for key in
                    ("POSTGRES_PASSWORD", "POSTGRES_MIGRATOR_PASSWORD", "POSTGRES_RUNTIME_PASSWORD")))
            result = subprocess.run(["sh", str(ROOT / "scripts/init-postgres-roles.sh")],
                env=values, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0)
            self.assertTrue(marker.exists())


if __name__ == "__main__":
    unittest.main()

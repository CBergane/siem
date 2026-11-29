"""Focused real-PG tests; opt in only on a disposable siem_privilege_drift_* DB.

Provide a runtime default connection and a separate privilege_control provisioner
connection, then run this module with SIEM_PRIVILEGE_DRIFT_TEST=1. No test DB is
created or flushed by this unittest class. Never point it at retained review data.
"""
import io
import os
import unittest

import django
from django.core.management import call_command, CommandError
from django.db import connections, transaction

from apps.incidents.readiness import IncidentBackendUnavailable, require_incident_backend


@unittest.skipUnless(os.environ.get("SIEM_PRIVILEGE_DRIFT_TEST") == "1",
                     "Requires an explicitly provisioned disposable privilege-drift database")
class RuntimePrivilegeDriftTests(unittest.TestCase):
    observations = []

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        django.setup()
        cls.runtime = connections["default"]
        cls.control = connections["privilege_control"]
        if cls.runtime.vendor != "postgresql" or cls.runtime.pg_version // 10000 != 16:
            raise RuntimeError("PostgreSQL 16 required; do not substitute SQLite")
        with cls.runtime.cursor() as cursor:
            cursor.execute("SELECT current_database(),current_user,session_user")
            name, user, session = cursor.fetchone()
        if not name.startswith("siem_privilege_drift_") or (user, session) != ("siem_app_runtime", "siem_app_runtime"):
            raise RuntimeError("Refusing an unrecognized test database or runtime identity")
        with cls.control.cursor() as cursor:
            cursor.execute("SELECT current_database(),current_user,session_user")
            if cursor.fetchone() != (name, "siem_bootstrap", "siem_bootstrap"):
                raise RuntimeError("Provisioner must target the same disposable test database")
        cls.database = cls.control.ops.quote_name(name)

    def sql(self, *statements):
        with transaction.atomic(using="privilege_control"), self.control.cursor() as cursor:
            for statement in statements:
                cursor.execute(statement)
        self.runtime.close()

    def reset(self):
        self.sql(
            f"ALTER DATABASE {self.database} OWNER TO siem_migrator",
            "ALTER SCHEMA public OWNER TO siem_migrator",
            f"REVOKE CREATE,TEMPORARY ON DATABASE {self.database} FROM PUBLIC,siem_app_runtime",
            f"GRANT CONNECT,CREATE,TEMPORARY ON DATABASE {self.database} TO siem_migrator",
            f"GRANT CONNECT ON DATABASE {self.database} TO siem_app_runtime",
            "REVOKE CREATE ON SCHEMA public FROM PUBLIC,siem_app_runtime",
            "GRANT USAGE,CREATE ON SCHEMA public TO siem_migrator",
            "GRANT USAGE ON SCHEMA public TO siem_app_runtime",
        )

    def observe(self, phase):
        with self.runtime.cursor() as cursor:
            cursor.execute("""SELECT current_database(),current_user,session_user,
                has_database_privilege(current_user,current_database(),'CREATE'),
                has_database_privilege(current_user,current_database(),'TEMPORARY'),
                has_schema_privilege(current_user,'public','CREATE'),
                (SELECT pg_get_userbyid(datdba)=current_user FROM pg_database WHERE datname=current_database()),
                (SELECT pg_get_userbyid(nspowner)=current_user FROM pg_namespace WHERE nspname='public')""")
            values = cursor.fetchone()
        record = dict(zip(["database", "user", "session_user", "database_create", "database_temp",
                           "schema_create", "database_owner", "schema_owner"], values))
        try:
            require_incident_backend()
            record["incident_backend_ready"] = True
        except IncidentBackendUnavailable:
            record["incident_backend_ready"] = False
        try:
            call_command("database_access", "check", stdout=io.StringIO())
            record["complete_runtime_ready"] = True
        except CommandError:
            record["complete_runtime_ready"] = False
        record.update(test=self._testMethodName, phase=phase)
        self.observations.append(record)
        return record

    def setUp(self):
        self.reset()
        self.assertTrue(self.observe("baseline")["complete_runtime_ready"])

    def tearDown(self):
        self.reset()
        self.assertTrue(self.observe("restored")["complete_runtime_ready"])

    def assert_rejected(self):
        record = self.observe("drift")
        self.assertFalse(record["complete_runtime_ready"], record)
        return record

    def test_restricted_baseline_is_ready(self):
        self.assertTrue(self.observe("unchanged")["complete_runtime_ready"])

    def test_database_create_is_rejected(self):
        self.sql(f"GRANT CREATE ON DATABASE {self.database} TO siem_app_runtime")
        self.assert_rejected()

    def test_database_temporary_is_rejected(self):
        self.sql(f"GRANT TEMPORARY ON DATABASE {self.database} TO siem_app_runtime")
        self.assert_rejected()

    def test_public_schema_create_is_rejected(self):
        self.sql("GRANT CREATE ON SCHEMA public TO siem_app_runtime")
        self.assert_rejected()

    def test_database_owner_without_create_or_temp_is_rejected(self):
        self.sql(f"ALTER DATABASE {self.database} OWNER TO siem_app_runtime",
                 f"REVOKE CREATE,TEMPORARY ON DATABASE {self.database} FROM siem_app_runtime")
        record = self.observe("drift")
        self.assertTrue(record["database_owner"])
        self.assertFalse(record["database_create"] or record["database_temp"])
        self.assertFalse(record["complete_runtime_ready"], record)

    def test_public_schema_owner_is_rejected(self):
        self.sql("ALTER SCHEMA public OWNER TO siem_app_runtime")
        self.assert_rejected()

    def test_public_schema_owner_without_create_is_rejected(self):
        self.sql("ALTER SCHEMA public OWNER TO siem_app_runtime",
                 "REVOKE CREATE ON SCHEMA public FROM siem_app_runtime")
        record = self.observe("drift")
        self.assertTrue(record["schema_owner"])
        self.assertFalse(record["schema_create"])
        self.assertFalse(record["complete_runtime_ready"], record)

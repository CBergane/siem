"""Probe Gunicorn 26.2.2 using a JSON document rendered by Compose.

Run in the approved runtime with the current source tree, without a project .env::

    python scripts/test_gunicorn_access_logging.py rendered-compose.json

Use --evidence-dir for synthetic HTTP observations and separate access/error logs.
The probe opens loopback listeners and never requires a database.
"""
import argparse
from collections import Counter
from datetime import datetime
import http.client
import json
import os
from pathlib import Path
import re
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.parse import urlencode

import gunicorn


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
TARGETS = (
    "/accounts/confirm-email/A1_CONFIRM_FAKE/",
    "/accounts/password/reset/key/a1-A1_RESET_FAKE/",
    "/health/?secret=A1_QUERY_FAKE",
    "/health/?" + urlencode({"next": "/accounts/confirm-email/A1_NESTED_FAKE/?key=fake"}),
    "/health/",
    "/accounts/unrecognized/A1_MALFORMED_FAKE/%ZZ",
)
MARKERS = (
    "A1_CONFIRM_FAKE", "A1_RESET_FAKE", "A1_QUERY_FAKE", "A1_NESTED_FAKE",
    "A1_REFERER_FAKE", "A1_MALFORMED_FAKE", "A1_ERROR_FAKE", "A1_AGENT_FAKE",
    "A1_COOKIE_FAKE", "A1_AUTH_FAKE", "A1_ACCOUNT_FAKE", "A1_BODY_FAKE",
    "a1-host-fake", "A1_HEADER_FAKE",
)
PROBE_APP = '''import time

def application(environ, start_response):
    path = environ["PATH_INFO"]
    if path.startswith("/__a1_error__/") or environ.get("HTTP_X_A1E_FAIL") == "1":
        raise RuntimeError("A1E_CONTROLLED_CAUSE_FAKE")
    time.sleep(0.01)
    status = "200 OK"
    if path.startswith("/accounts/unrecognized/"):
        status = "404 Not Found"
    elif environ["REQUEST_METHOD"] == "POST":
        status = "403 Forbidden"
    body = b"synthetic response"
    start_response(status, [("Content-Type", "text/plain"), ("Content-Length", str(len(body)))])
    return [body]
'''
DJANGO_PROBE_APP = '''import logging
from django.conf import settings
from django.urls import path
from config.wsgi import application
from config.urls import urlpatterns as project_patterns

def fail(request, unused):
    raise ValueError("A1E_DJANGO_CAUSE_FAKE")

urlpatterns = [path("__a1e_django__/<path:unused>", fail)] + project_patterns
settings.ROOT_URLCONF = __name__
# Observe the independent Django record without removing its existing handlers.
logging.getLogger("django.request").addHandler(logging.StreamHandler())
'''


def probe(arguments, application, directory, label, requests, *, fail_requests=False, reject_header=False):
    """Keep the rendered logging/worker options while substituting an isolated listener."""
    command = list(arguments)
    command[0] = application
    environment = dict(os.environ)
    environment.pop("GUNICORN_CMD_ARGS", None)
    environment["PYTHONPATH"] = str(directory) + os.pathsep + str(ROOT)
    access_path = OUTPUT / (label + "-access.log")
    error_path = OUTPUT / (label + "-error.log")
    observations = []
    with socket.socket() as listener, access_path.open("x") as access, error_path.open("x") as errors:
        listener.bind(("127.0.0.1", 0))
        listener.listen(128)
        port = listener.getsockname()[1]
        command[command.index("--bind") + 1] = "fd://" + str(listener.fileno())
        process = subprocess.Popen(
            [sys.executable, "-m", "gunicorn", *command], cwd=directory,
            env=environment, pass_fds=(listener.fileno(),), start_new_session=True,
            stdout=access, stderr=errors,
        )
        try:
            deadline = time.monotonic() + 15
            while error_path.read_text().count("Booting worker with pid:") < 4:
                if process.poll() is not None or time.monotonic() > deadline:
                    raise AssertionError("Gunicorn did not start four workers\n" + error_path.read_text())
                time.sleep(0.05)
            for method, target in requests:
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    body = "username=A1_ACCOUNT_FAKE&password=A1_BODY_FAKE" if method == "POST" else None
                    connection.request(method, target, body, headers={
                        "Host": "a1-host-fake.invalid",
                        "Referer": "https://example.invalid/accounts/confirm-email/A1_REFERER_FAKE/?secret=fake",
                        "User-Agent": "A1_AGENT_FAKE", "Cookie": "session=A1_COOKIE_FAKE",
                        "Authorization": "Bearer A1_AUTH_FAKE", "X-Forwarded-For": "192.0.2.123",
                        "X-Forwarded-Host": "A1_HEADER_FAKE.invalid",
                        "Content-Type": "application/x-www-form-urlencoded",
                        "X-A1E-Fail": "1" if fail_requests else "0",
                    })
                    response = connection.getresponse()
                    observations.append({"method": method, "target": target, "status": response.status,
                                         "bytes": len(response.read()), "location": response.getheader("Location")})
                finally:
                    connection.close()
            if reject_header:
                target = "/accounts/unrecognized/A1E_REJECT_TARGET_FAKE/?key=A1E_REJECT_QUERY_FAKE"
                with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
                    connection.sendall((
                        "GET " + target + " HTTP/1.1\r\nHost: a1-host-fake.invalid\r\n"
                        "X Bad A1E_REJECT_HEADER_FAKE: A1E_REJECT_VALUE_FAKE\r\n\r\n"
                    ).encode("ascii"))
                    with connection.makefile("rb") as response:
                        status = int(response.readline().split()[1])
                        observations.append({"method": "GET", "target": target, "status": status})
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)
        if process.returncode != 0:
            raise AssertionError("Gunicorn exited unsuccessfully\n" + error_path.read_text())
    (OUTPUT / (label + "-http.json")).write_text(json.dumps(observations, indent=2) + "\n")
    return access_path.read_text().splitlines(), error_path.read_text(), observations


class AccessLoggingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if gunicorn.__version__ != "26.2.2":
            raise AssertionError("Use the approved Gunicorn 26.2.2 runtime")
        document = json.loads(COMPOSE_CONFIG.read_text())
        command = document["services"]["web"]["command"]
        cls.command = shlex.split(command) if isinstance(command, str) else command
        if cls.command[:3] != ["sh", "scripts/start-runtime.sh", "gunicorn"]:
            raise AssertionError("The database admission wrapper must precede Gunicorn")
        cls.arguments = cls.command[3:]
        original = list(cls.arguments)
        unprotected = list(cls.arguments)
        if "--logger-class" in unprotected:
            offset = unprotected.index("--logger-class")
            del unprotected[offset:offset + 2]
        original = list(unprotected)
        offset = original.index("--access-logformat")
        del original[offset:offset + 2]
        with tempfile.TemporaryDirectory(prefix="siem-a1-wsgi-") as temporary:
            directory = Path(temporary)
            (directory / "a1_probe.py").write_text(PROBE_APP)
            (directory / "a1e_django.py").write_text(DJANGO_PROBE_APP)
            config = subprocess.run(
                [sys.executable, "-m", "gunicorn", *cls.arguments, "--print-config"],
                cwd=ROOT, capture_output=True, text=True,
            )
            if config.returncode:
                raise AssertionError("Gunicorn rejected the rendered command\n" + config.stderr)
            (OUTPUT / "gunicorn-print-config.txt").write_text(config.stdout)
            cls.effective = {}
            for line in config.stdout.splitlines():
                if " = " in line:
                    name, value = line.split(" = ", 1)
                    cls.effective[name.strip()] = value
            selected = {name: cls.effective[name] for name in
                        ("bind", "workers", "timeout", "accesslog", "errorlog", "access_log_format", "logger_class")}
            selected["application"] = cls.arguments[0]
            (OUTPUT / "effective-config.json").write_text(json.dumps(selected, indent=2) + "\n")
            requests = [(method, path) for path in TARGETS for method in ("GET", "POST")]
            requests.append(("GET", "/__a1_error__/A1_ERROR_FAKE?key=A1_QUERY_FAKE"))
            cls.original = probe(original, "a1_probe:application", directory, "original", requests)
            cls.current = probe(cls.arguments, "a1_probe:application", directory, "current", requests)
            cls.project = probe(cls.arguments, "config.wsgi:application", directory, "project", [
                ("GET", "/health/"), ("GET", "/"),
                ("GET", "/accounts/unrecognized/A1_MALFORMED_FAKE/"),
            ])
            errors = [("GET", target) for target in TARGETS]
            cls.unprotected_errors = probe(unprotected, "a1_probe:application", directory, "unprotected-errors",
                                           errors, fail_requests=True, reject_header=True)
            cls.protected_errors = probe(cls.arguments, "a1_probe:application", directory, "protected-errors",
                                         errors, fail_requests=True, reject_header=True)
            cls.django = probe(cls.arguments, "a1e_django:application", directory, "django", [
                ("GET", "/__a1e_django__/A1E_DJANGO_TARGET_FAKE?key=A1E_DJANGO_QUERY_FAKE"),
            ])

    def test_effective_command_keeps_startup_and_only_metadata_atoms(self):
        self.assertEqual(self.arguments[:1], ["config.wsgi:application"])
        self.assertEqual(self.effective["workers"], "4")
        self.assertEqual(self.effective["timeout"], "120")
        self.assertEqual(self.effective["bind"], "['0.0.0.0:8000']")
        self.assertEqual(self.effective["accesslog"], "-")
        self.assertEqual(self.effective["errorlog"], "-")
        atoms = re.findall(r"%\(([^)]+)\)s", self.effective["access_log_format"])
        self.assertEqual(Counter(atoms), Counter(["h", "t", "m", "s", "B", "D"]))

    def test_original_default_exposes_synthetic_secrets(self):
        access = "\n".join(self.original[0])
        for marker in MARKERS[:7]:
            with self.subTest(marker=marker):
                self.assertIn(marker, access)
        self.assertIn("/accounts/", access)
        self.assertIn("https://example.invalid/", access)

    def test_access_records_preserve_metadata_and_exclude_secret_inputs(self):
        for records, _, observations in (self.current, self.project):
            self.assertEqual(len(records), len(observations))
            for record, observed in zip(records, observations):
                with self.subTest(target=observed["target"], method=observed["method"]):
                    match = re.fullmatch(
                        r"peer=(\S+) time=(\[[^]]+\]) method=(\S+) status=(\d{3}) bytes=(\d+) duration_us=(\d+)",
                        record,
                    )
                    self.assertIsNotNone(match, record)
                    peer, stamp, method, status, size, duration = match.groups()
                    self.assertEqual(peer, "127.0.0.1")
                    datetime.strptime(stamp, "[%d/%b/%Y:%H:%M:%S %z]")
                    self.assertEqual(method, observed["method"])
                    self.assertEqual(int(status), observed["status"])
                    # Gunicorn logs its generated 500 before writing the error body.
                    expected_size = 0 if observed["status"] == 500 else observed["bytes"]
                    self.assertEqual(int(size), expected_size)
                    self.assertGreater(int(duration), 0)
            access = "\n".join(records)
            for marker in MARKERS:
                self.assertNotIn(marker, access)
            for forbidden in ("/accounts/", "/health/", "secret=", "next=", "https://", "?", "192.0.2.123"):
                self.assertNotIn(forbidden, access)
        self.assertEqual({item["status"] for item in self.current[2]}, {200, 403, 404, 500})
        self.assertEqual([item["status"] for item in self.project[2]], [200, 302, 404])
        self.assertEqual(self.project[2][1]["location"], "/landing/")

    def test_operational_failure_stays_visible_in_error_log(self):
        for _, errors, _ in (self.original, self.current):
            self.assertEqual(errors.count("Booting worker with pid:"), 4)
            self.assertIn("A1E_CONTROLLED_CAUSE_FAKE", errors)
            self.assertIn("[ERROR]", errors)
        (OUTPUT / "error-boundary.json").write_text(json.dumps({
            "operational_failure_visible": True,
            "gunicorn_error_contains_synthetic_request_marker": "A1_ERROR_FAKE" in self.current[1],
            "ordinary_django_404_contains_synthetic_request_marker": "A1_MALFORMED_FAKE" in self.project[1],
            "mirrored_django_exception_record_contains_marker": "A1E_DJANGO_TARGET_FAKE" in self.django[1],
            "django_exception_capture": "A test-only handler mirrors the record without removing existing handlers",
        }, indent=2) + "\n")
        self.assertNotIn("A1_MALFORMED_FAKE", self.project[1])

    def test_gunicorn_request_targets_and_headers_are_redacted(self):
        baseline = self.unprotected_errors[1]
        protected = self.protected_errors[1]
        for marker in ("A1_CONFIRM_FAKE", "A1_RESET_FAKE", "A1_QUERY_FAKE", "A1_NESTED_FAKE",
                       "A1_MALFORMED_FAKE", "A1E_REJECT_HEADER_FAKE"):
            self.assertIn(marker, baseline)
        self.assertEqual([event["status"] for event in self.protected_errors[2]], [500] * 6 + [400])
        self.assertEqual(protected.count("RuntimeError: A1E_CONTROLLED_CAUSE_FAKE"), 6)
        self.assertEqual(protected.count("[ERROR] Error handling request GET [request]"), 6)
        self.assertIn("Traceback (most recent call last):", protected)
        self.assertIn("self.handle_request(listener, req, client, addr)", protected)
        self.assertIn("[WARNING] Invalid request [request] exception=InvalidHeaderName", protected)
        self.assertEqual(self.effective["logger_class"], "config.gunicorn_logging.RequestTargetSafeLogger")
        combined = protected + "\n".join(self.protected_errors[0]) + self.current[1]
        for marker in (*MARKERS, "A1E_REJECT_TARGET_FAKE", "A1E_REJECT_QUERY_FAKE",
                       "A1E_REJECT_HEADER_FAKE", "A1E_REJECT_VALUE_FAKE"):
            self.assertNotIn(marker, combined)

    def test_django_exception_uses_safe_application_diagnostics(self):
        self.assertEqual(self.django[2][0]["status"], 500)
        self.assertIn("ValueError: A1E_DJANGO_CAUSE_FAKE", self.django[1])
        self.assertIn("Request [request] method=GET status=500", self.django[1])
        self.assertNotIn("Error handling request GET", self.django[1])
        for marker in ("A1E_DJANGO_TARGET_FAKE", "A1E_DJANGO_QUERY_FAKE"):
            self.assertNotIn(marker, self.django[1] + "\n".join(self.django[0]))

    def test_logger_preserves_unrelated_errors_and_single_uri_shape(self):
        from gunicorn.config import Config
        from config.gunicorn_logging import RequestTargetSafeLogger

        logger = RequestTargetSafeLogger(Config())
        with self.assertLogs("gunicorn.error", level="WARNING") as captured:
            try:
                raise RuntimeError("A1E_SAFE_CAUSE_FAKE")
            except RuntimeError:
                logger.exception("Error handling request %s", "/accounts/A1E_SINGLE_TARGET_FAKE")
                logger.exception("Unrelated operational failure %s", "A1E_SAFE_DETAIL_FAKE")
                logger.warning("Unrelated warning %s", "A1E_SAFE_WARNING_FAKE")
        self.assertEqual([record.getMessage() for record in captured.records], [
            "Error handling request [request]", "Unrelated operational failure A1E_SAFE_DETAIL_FAKE",
            "Unrelated warning A1E_SAFE_WARNING_FAKE",
        ])
        self.assertEqual([record.levelname for record in captured.records], ["ERROR", "ERROR", "WARNING"])
        self.assertIs(captured.records[0].exc_info[0], RuntimeError)
        self.assertIn("RuntimeError: A1E_SAFE_CAUSE_FAKE", "\n".join(captured.output))
        self.assertNotIn("A1E_SINGLE_TARGET_FAKE", "\n".join(captured.output))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("compose_config", type=Path, help="JSON converted from an actual Compose config render")
    parser.add_argument("--evidence-dir", type=Path)
    options, test_arguments = parser.parse_known_args()
    COMPOSE_CONFIG = options.compose_config.resolve()
    with tempfile.TemporaryDirectory(prefix="siem-a1-evidence-") as temporary:
        OUTPUT = options.evidence_dir or Path(temporary) / "results"
        OUTPUT.mkdir()
        unittest.main(argv=[sys.argv[0], *test_arguments])

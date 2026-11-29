"""Run focused Django diagnostics checks in the approved runtime without a .env.

    python scripts/test_django_request_logging.py --evidence-dir /tmp/new-results -v

Requests are synthetic, database access is prohibited, and email stays in memory.
"""
import argparse
import json
import logging
import os
from pathlib import Path
import sys
import tempfile
import unittest
from urllib.parse import urlencode, urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
if (ROOT / ".env").exists():
    raise RuntimeError("Use an isolated source copy without a private .env")
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")

import django
django.setup()

from django.core import mail
from django.test import Client, RequestFactory, SimpleTestCase, override_settings
from django.urls import re_path
from django.utils.log import AdminEmailHandler, RequireDebugFalse, RequireDebugTrue
from django.views.debug import ExceptionReporter


def controlled_failure(request):
    # Retain a request-data alias to test the reporter's local-variable boundary.
    request_context = request.META
    raise RuntimeError("A1D_SAFE_CAUSE_FAKE")


urlpatterns = [re_path(r"^error/.*$", controlled_failure)]


class RecordCapture(logging.Handler):
    def __init__(self):
        super().__init__()
        self.records = []
        self.lines = []
        self.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))

    def emit(self, record):
        self.records.append(record)
        self.lines.append(self.format(record))


CASES = (
    ("reset", "/error/reset/uid-A1D_RESET_FAKE/", "GET"),
    ("confirmation", "/error/confirm/A1D_CONFIRM_FAKE/", "GET"),
    ("query", "/error/?secret=A1D_QUERY_FAKE", "GET"),
    ("next", "/error/?" + urlencode({"next": "/reset/A1D_NEXT_FAKE/?key=fake"}), "GET"),
    ("referer", "/error/", "GET"),
    ("normal", "/error/", "GET"),
    ("credentials", "/error/", "POST"),
)
MARKERS = (
    "A1D_RESET_FAKE", "A1D_CONFIRM_FAKE", "A1D_QUERY_FAKE", "A1D_NEXT_FAKE",
    "A1D_REFERER_FAKE", "A1D_AUTH_FAKE", "A1D_COOKIE_FAKE", "A1D_HEADER_FAKE",
    "A1D_ACCOUNT_FAKE", "A1D_PASSWORD_FAKE", "A1D_404_FAKE", "A1D_SETTING_FAKE",
)


def save(name, value):
    with (OUTPUT / name).open("x") as stream:
        stream.write(json.dumps(value, indent=2, default=str) + "\n")


@override_settings(
    DEBUG=False, ROOT_URLCONF=__name__, ALLOWED_HOSTS=["testserver"],
    EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
    ADMINS=[("Synthetic operator", "operator@example.invalid")],
    SERVER_EMAIL="errors@example.invalid", INTERNAL_IPS=["127.0.0.1"],
    REPORTING_CONTEXT="A1D_SETTING_FAKE",
)
class DjangoRequestLoggingTests(SimpleTestCase):
    def setUp(self):
        self.assertEqual(django.get_version(), "5.2.19")
        self.client = Client(raise_request_exception=False)
        self.capture = RecordCapture()
        self.logger = logging.getLogger("django.request")
        self.logger.addHandler(self.capture)
        self.addCleanup(self.logger.removeHandler, self.capture)
        mail.get_connection()
        mail.outbox.clear()
        self.admin_handler = next(handler for handler in logging.getLogger("django").handlers
                                  if isinstance(handler, AdminEmailHandler))
        self.addCleanup(setattr, self.admin_handler, "include_html", self.admin_handler.include_html)

    def request_case(self, case):
        label, target, method = case
        headers = {} if label == "normal" else {
            "HTTP_REFERER": "https://example.invalid/reset/A1D_REFERER_FAKE/?key=fake",
            "HTTP_AUTHORIZATION": "Bearer A1D_AUTH_FAKE",
            "HTTP_COOKIE": "a1d_cookie=A1D_COOKIE_FAKE", "HTTP_X_DIAGNOSTIC": "A1D_HEADER_FAKE",
        }
        if method == "POST":
            response = self.client.post(target, {"username": "A1D_ACCOUNT_FAKE", "password": "A1D_PASSWORD_FAKE"}, **headers)
        else:
            response = self.client.get(target, **headers)
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.wsgi_request.path, urlsplit(target).path)
        if label == "next":
            self.assertIn("A1D_NEXT_FAKE", response.wsgi_request.GET["next"])
        if method == "POST":
            self.assertEqual(response.wsgi_request.POST["password"], "A1D_PASSWORD_FAKE")
        return response

    def assert_no_request_markers(self, text):
        for marker in MARKERS:
            with self.subTest(marker=marker):
                self.assertFalse(marker in text, f"{marker} appeared in protected diagnostics")

    def test_request_records_and_stream_output_are_safe(self):
        observations = []
        for case in CASES:
            response = self.request_case(case)
            record = self.capture.records[-1]
            observed = {
                "case": case[0], "status": response.status_code, "logger": record.name,
                "level": record.levelname, "created": record.created, "message": record.getMessage(),
                "request_path": record.request.path, "request_GET": dict(record.request.GET),
                "request_POST": dict(record.request.POST), "request_META": record.request.META,
                "request_cookies": record.request.COOKIES, "formatted": self.capture.lines[-1],
            }
            observations.append(observed)
        save("request-records.json", observations)
        self.assertEqual(len(self.capture.records), len(CASES))
        self.assert_no_request_markers(json.dumps(observations, default=str))
        for record in self.capture.records:
            self.assertEqual(record.levelname, "ERROR")
            self.assertGreater(record.created, 0)
            self.assertEqual(record.request.path, "/[request]")
            self.assertIs(record.exc_info[0], RuntimeError)
        self.assertIn("RuntimeError: A1D_SAFE_CAUSE_FAKE", "\n".join(self.capture.lines))

    def test_admin_email_subject_text_and_html_are_safe(self):
        messages = []
        for include_html in (False, True):
            self.admin_handler.include_html = include_html
            for case in CASES:
                previous_count = len(mail.outbox)
                self.request_case(case)
                self.assertEqual(len(mail.outbox), previous_count + 1)
                message = mail.outbox[-1]
                html = str(message.alternatives[0].content) if message.alternatives else None
                messages.append({"case": case[0], "include_html": include_html,
                                 "to": message.to, "subject": message.subject,
                                 "text": message.body, "html": html})
        save("admin-emails.json", messages)
        self.assertEqual(len(messages), 14)
        self.assert_no_request_markers(json.dumps(messages))
        for message in messages:
            self.assertEqual(message["to"], ["operator@example.invalid"])
            self.assertIn("ERROR (internal IP)", message["subject"])
            self.assertIn("RuntimeError", message["text"])
            self.assertIn("A1D_SAFE_CAUSE_FAKE", message["text"])
            self.assertIn("controlled_failure", message["text"])
            self.assertEqual(message["html"] is not None, message["include_html"])

    def test_stock_reporter_output_uses_the_safe_snapshot(self):
        response = self.request_case(CASES[0])
        record = self.capture.records[-1]
        reporter = self.admin_handler.reporter_class(record.request, *record.exc_info, is_email=True)
        data = reporter.get_traceback_data()
        result = {"request_url": data["request_insecure_uri"], "GET": list(data["request_GET_items"]),
                  "META": data["request_meta"], "locals": [frame.get("vars") for frame in data["frames"]],
                  "text": reporter.get_traceback_text(), "html": reporter.get_traceback_html()}
        save("reporter-output.json", result)
        self.assertIs(self.admin_handler.reporter_class, ExceptionReporter)
        self.assert_no_request_markers(json.dumps(result, default=str))
        self.assertIn("A1D_SAFE_CAUSE_FAKE", result["text"])
        self.assertIn("RuntimeError", result["html"])
        self.assertIn("A1D_RESET_FAKE", response.wsgi_request.path)

    def test_ordinary_404_preserves_status_and_does_not_send_error_email(self):
        response = self.client.get("/missing/A1D_404_FAKE/?key=A1D_QUERY_FAKE")
        record = self.capture.records[-1]
        save("404-record.json", {"status": response.status_code, "level": record.levelname,
                                 "message": record.getMessage(), "formatted": self.capture.lines[-1]})
        self.assertEqual(response.status_code, 404)
        self.assertEqual(record.levelname, "WARNING")
        self.assertEqual(len(mail.outbox), 0)
        self.assert_no_request_markers(self.capture.lines[-1])

    def test_non_request_operational_error_is_preserved(self):
        logger = logging.getLogger("django")
        capture = RecordCapture()
        logger.addHandler(capture)
        self.addCleanup(logger.removeHandler, capture)
        self.admin_handler.include_html = True
        try:
            raise ValueError("A1D_OPERATIONAL_CAUSE_FAKE")
        except ValueError:
            logger.error("A1D non-request operational error", exc_info=True)
        message = mail.outbox[-1]
        save("non-request.json", {"message": capture.records[-1].getMessage(),
                                  "text": message.body, "html": str(message.alternatives[0].content)})
        self.assertFalse(hasattr(capture.records[-1], "request"))
        self.assertEqual(capture.records[-1].getMessage(), "A1D non-request operational error")
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn("ValueError", message.body)
        self.assertIn("A1D_OPERATIONAL_CAUSE_FAKE", message.body)

    def test_handler_filter_rejects_untrusted_context_and_preserves_ip_classification(self):
        observations = []
        for peer in ("127.0.0.1", "2001:db8::1", "A1D_HEADER_FAKE", "fe80::1%A1D_HEADER_FAKE"):
            request = RequestFactory().get("/reset/A1D_RESET_FAKE/?key=A1D_QUERY_FAKE", REMOTE_ADDR=peer)
            request.method = "A1D_HEADER_FAKE"
            record = logging.makeLogRecord({
                "name": "django.security.synthetic", "levelno": logging.ERROR, "levelname": "ERROR",
                "msg": "A1D_RESET_FAKE", "args": (), "request": request, "status_code": "A1D_QUERY_FAKE",
                "exc_info": None,
            })
            self.admin_handler.handle(record)
            message = mail.outbox[-1]
            observations.append({"subject": message.subject, "text": message.body})
            classification = "internal" if peer == "127.0.0.1" else "EXTERNAL"
            self.assertIn(f"ERROR ({classification} IP)", message.subject)
            self.assertIn("method=OTHER status=0", message.subject)
            self.assertEqual(record.request.META["REMOTE_ADDR"], peer)
            self.assertEqual(record.msg, "A1D_RESET_FAKE")
        save("handler-context.json", observations)
        self.assert_no_request_markers(json.dumps(observations))

    def test_existing_handler_and_notification_policy_is_preserved(self):
        handlers = logging.getLogger("django").handlers
        result = [{"class": type(handler).__module__ + "." + type(handler).__name__,
                   "level": handler.level, "filters": [type(item).__name__ for item in handler.filters]}
                  for handler in handlers]
        save("handler-graph.json", result)
        self.assertEqual(len(handlers), 2)
        console = next(handler for handler in handlers if not isinstance(handler, AdminEmailHandler))
        self.assertTrue(any(isinstance(item, RequireDebugTrue) for item in console.filters))
        self.assertTrue(any(isinstance(item, RequireDebugFalse) for item in self.admin_handler.filters))
        self.assertEqual(self.admin_handler.level, logging.ERROR)
        self.assertFalse(self.admin_handler.include_html)
        self.assertIsNone(self.admin_handler.email_backend)
        self.assertIs(self.admin_handler.reporter_class, ExceptionReporter)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-dir", type=Path)
    options, test_arguments = parser.parse_known_args()
    with tempfile.TemporaryDirectory(prefix="siem-a1d-") as temporary:
        OUTPUT = options.evidence_dir or Path(temporary) / "results"
        OUTPUT.mkdir()
        unittest.main(argv=[sys.argv[0], *test_arguments])

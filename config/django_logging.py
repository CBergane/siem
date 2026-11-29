"""Protect Django request diagnostics without changing the live request."""
from copy import copy
from ipaddress import ip_address
import logging

from django.conf import settings
from django.http import HttpRequest
from django.views.debug import SafeExceptionReporterFilter


class RequestReportFilter(SafeExceptionReporterFilter):
    def get_traceback_frame_variables(self, request, tb_frame):
        # Locals can alias the original request or its headers and credentials.
        return []

    def get_safe_settings(self):
        return {name: getattr(settings, name)
                for name in ("INSTALLED_APPS", "MIDDLEWARE", "SETTINGS_MODULE")}


class RequestDiagnosticFilter(logging.Filter):
    def filter(self, record):
        request = getattr(record, "request", None)
        if not isinstance(request, HttpRequest):
            return True

        safe = HttpRequest()
        safe.path = safe.path_info = "/[request]"
        safe.method = request.method if request.method in {
            "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT",
        } else "OTHER"
        safe.META = {"REQUEST_METHOD": safe.method, "SERVER_NAME": "request.invalid", "SERVER_PORT": "80"}
        peer = request.META.get("REMOTE_ADDR")
        if isinstance(peer, str) and "%" not in peer:
            try:
                ip_address(peer)
            except ValueError:
                pass
            else:
                # Keep the exact valid address for AdminEmailHandler's IP classification.
                safe.META["REMOTE_ADDR"] = peer
        safe.user = "[request user omitted]"
        safe.exception_reporter_filter = RequestReportFilter()

        protected = copy(record)
        protected.request = safe
        protected.msg = "Request [request] method=%s status=%s"
        status = getattr(record, "status_code", None)
        protected.args = (safe.method, status if isinstance(status, int) and 100 <= status <= 599 else 0)
        protected.exc_text = None
        return protected

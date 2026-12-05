from datetime import datetime, timezone
from unittest import TestCase
from unittest.mock import patch

from django.utils.timezone import override

from apps.ingest.parsers.nginx import NginxParser


class NginxTimestampTests(TestCase):
    def parse_timestamp(self, time_local):
        line = f'192.0.2.1 - - [{time_local}] "GET / HTTP/1.1" 200 42 "-" "curl"'
        return NginxParser().parse(line)["timestamp"]

    @override("Europe/Stockholm")
    def test_preserves_log_offset_and_event_instant(self):
        cases = (
            ("05/Dec/2026:20:57:56 +0000", "+0000", "2026-12-05T20:57:56+00:00"),
            ("05/Jul/2026:20:57:56 +0000", "+0000", "2026-07-05T20:57:56+00:00"),
            ("05/Dec/2026:01:15:00 +0530", "+0530", "2026-12-04T19:45:00+00:00"),
            ("05/Jul/2026:23:15:00 -0400", "-0400", "2026-07-06T03:15:00+00:00"),
        )
        for raw, offset, utc_instant in cases:
            with self.subTest(raw=raw):
                timestamp = self.parse_timestamp(raw)
                self.assertEqual(timestamp.astimezone(timezone.utc).isoformat(), utc_instant)
                self.assertEqual(timestamp.strftime("%z"), offset)

    @override("Europe/Stockholm")
    def test_missing_or_invalid_offset_keeps_existing_local_time_fallback(self):
        for raw in ("05/Dec/2026:20:57:56", "05/Dec/2026:20:57:56 invalid"):
            with self.subTest(raw=raw):
                timestamp = self.parse_timestamp(raw)
                self.assertEqual(timestamp.isoformat(), "2026-12-05T20:57:56+01:00")

    def test_invalid_date_uses_current_time(self):
        now = datetime(2026, 12, 6, tzinfo=timezone.utc)
        with patch("apps.ingest.parsers.nginx.timezone.now", return_value=now):
            self.assertEqual(self.parse_timestamp("31/Nov/2026:20:57:56 +0000"), now)

    def test_unmatched_line_returns_none(self):
        self.assertIsNone(NginxParser().parse("invalid log line"))

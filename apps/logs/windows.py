"""Shared inclusive UTC bounds for rolling security-event counts."""
from datetime import timedelta, timezone as dt_timezone

from django.core.exceptions import BadRequest
from django.utils import timezone


def event_window(hours=24):
    try:
        hours = int(hours)
    except (TypeError, ValueError):
        raise BadRequest("hours must be an integer from 1 to 720") from None
    if not 1 <= hours <= 720:
        raise BadRequest("hours must be an integer from 1 to 720")
    end = timezone.now().astimezone(dt_timezone.utc)
    return hours, end - timedelta(hours=hours), end

"""Typed display snapshots, never raw delivery errors or channel configuration."""
import ipaddress
import json
import re

from django.utils.dateparse import parse_datetime


def _count(value):
    return value if type(value) is int and value >= 0 else None


def _label(value):
    if (not isinstance(value, str) or len(value) > 80 or
            re.search(r"[<>@:=/\\\r\n]|password|secret|token|credential|webhook", value, re.I)):
        return "Unknown country"
    return value.strip() or "Unknown country"


def alert_snapshot(alert):
    """Both existing producers use count pairs; the active checker also uses dicts.

    Country codes come only from stored codes or stored Unicode flags, never
    guesses based on names. flags.js performs the shared assigned-code validation.
    """
    details = alert.details if isinstance(alert.details, dict) else {}
    ips, countries = [], []
    raw_ips = details.get("top_ips")
    for item in raw_ips[:10] if isinstance(raw_ips, list) else []:
        if isinstance(item, dict):
            ip, count = item.get("ip"), item.get("count")
        elif isinstance(item, (list, tuple)) and len(item) == 2:
            ip, count = item
        else:
            continue
        try:
            ip = str(ipaddress.ip_address(ip)) if isinstance(ip, str) else None
        except ValueError:
            continue
        if ip and _count(count) is not None:
            ips.append({"ip": ip, "count": count})

    raw_countries = details.get("top_countries")
    for item in raw_countries[:10] if isinstance(raw_countries, list) else []:
        code = ""
        if isinstance(item, dict):
            code = item.get("country_code", item.get("code", ""))
            name = item.get("country_name", item.get("name", code))
            count = item.get("count")
        elif isinstance(item, (list, tuple)) and len(item) == 2:
            name, count = item
            if isinstance(name, str) and len(name) >= 2:
                if all(0x1F1E6 <= ord(c) <= 0x1F1FF for c in name[:2]):
                    code = "".join(chr(ord(c) - 127397) for c in name[:2])
                    name = name[2:].strip() or code
                elif re.fullmatch(r"[a-zA-Z]{2}", name.strip()):
                    code = name.strip()
        else:
            continue
        code = code.strip().upper() if isinstance(code, str) else ""
        if not re.fullmatch(r"[A-Z]{2}", code):
            code = ""
        if _count(count) is not None:
            countries.append({"code": code, "name": _label(name), "count": count})

    deliveries = []
    raw_deliveries = alert.notifications_sent
    for result in raw_deliveries[:20] if isinstance(raw_deliveries, list) else []:
        if not isinstance(result, dict):
            continue
        kind = result.get("channel_type")
        if kind not in ("email", "slack", "discord", "webhook"):
            kind = "Notification"
        success = result.get("success")
        status = "Succeeded" if success is True else "Failed" if success is False else "Not recorded"
        timestamp = result.get("timestamp")
        try:
            timestamp = parse_datetime(timestamp) if isinstance(timestamp, str) else None
        except ValueError:
            timestamp = None
        deliveries.append({"type": kind, "status": status, "timestamp": timestamp})
    # Counts cover all recorded results, including those beyond the display cap.
    results = [r for r in raw_deliveries if isinstance(r, dict)] if isinstance(raw_deliveries, list) else []
    succeeded = sum(r.get("success") is True for r in results)
    failed = sum(r.get("success") is False for r in results)
    safe = {"event_count": alert.event_count, "top_ips": ips, "top_countries": countries}
    return {**safe, "ips": ips, "countries": countries, "deliveries": deliveries,
            "delivery_count": len(results), "succeeded": succeeded, "failed": failed,
            "unrecorded": len(results) - succeeded - failed,
            "json": json.dumps(safe, ensure_ascii=False, indent=2)}

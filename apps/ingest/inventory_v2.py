"""Pure v2 inventory preparation; deliberately disconnected from HTTP and writes.

Callers supply authenticated registry identity and an explicit trusted time.
The result is bound to PreparedDelivery separately in inventory_persistence.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import math
from uuid import UUID

from apps.logs.models import InventorySnapshot, ServiceSnapshot


class InventoryValidationError(ValueError):
    def __init__(self, code="invalid_payload"):
        self.code = code
        self.http_status = 413 if code == "payload_too_large" else 400
        super().__init__(code)


@dataclass(frozen=True)
class PreparedInventory:
    snapshot: InventorySnapshot | ServiceSnapshot
    response_body: bytes
    http_status: int = 202


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError
    return number


def _load_json(raw_body, *, allow_array=False):
    if len(raw_body) > 1048576:
        raise InventoryValidationError("payload_too_large")
    try:
        data = json.loads(
            raw_body.decode("utf-8"), object_pairs_hook=_unique_object,
            parse_float=_finite_float, parse_constant=_finite_float,
        )
        pending = [data]
        while pending:
            value = pending.pop()
            if isinstance(value, dict):
                pending.extend(value)
                pending.extend(value.values())
            elif isinstance(value, list):
                pending.extend(value)
            elif isinstance(value, str):
                if "\x00" in value:
                    raise ValueError
                value.encode("utf-8")
    except (ValueError, UnicodeError, RecursionError, OverflowError):
        raise InventoryValidationError() from None
    if not isinstance(data, dict) and not (allow_array and isinstance(data, list)):
        raise InventoryValidationError()
    return data


def _prepare_snapshot(*, raw_body, organization_uuid, delivery_uuid, trusted_time, model):
    if (not isinstance(raw_body, bytes) or not isinstance(organization_uuid, UUID)
            or not isinstance(delivery_uuid, UUID) or delivery_uuid.version != 4
            or not isinstance(trusted_time, datetime)):
        raise ValueError("Invalid inventory preparation input")
    try:
        if trusted_time.utcoffset() is None:
            raise ValueError
        default_time = trusted_time.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ValueError("Invalid inventory preparation input") from None

    data = _load_json(raw_body)
    hostname = data.get("server_name", "unknown")
    if not isinstance(hostname, str) or not 1 <= len(hostname) <= 255:
        raise InventoryValidationError()

    if model is ServiceSnapshot:
        payload = data.get("services")
        if not isinstance(payload, list) or not payload:
            raise InventoryValidationError()
        for entry in payload:
            if (not isinstance(entry, dict) or not isinstance(entry.get("name"), str)
                    or not entry["name"]
                    or ("state" in entry and not isinstance(entry["state"], str))
                    or ("enabled" in entry and type(entry["enabled"]) is not bool)):
                raise InventoryValidationError()
        payload_field, time_field, time_key = "services", "captured_at", "captured_at"
    else:
        payload = data.get("payload")
        if not isinstance(payload, dict) or not payload:
            raise InventoryValidationError()
        payload_field, time_field = "payload", "timestamp"
        time_key = "timestamp" if "timestamp" in data else "captured_at"

    captured_at = default_time
    if time_key in data:
        seconds = data[time_key]
        if type(seconds) is not int or not 0 <= seconds <= 253402300799:
            raise InventoryValidationError()
        captured_at = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds)

    snapshot = model(
        organization_id=organization_uuid, source_host=hostname,
        **{payload_field: payload, time_field: captured_at},
    )
    response_body = json.dumps({
        "delivery_id": str(delivery_uuid), "result": "accepted",
        "accepted_count": 1, "rejected": [],
    }, separators=(",", ":")).encode("utf-8")
    return PreparedInventory(snapshot=snapshot, response_body=response_body)


def prepare_inventory_v2(
    *, raw_body: bytes, organization_uuid: UUID, delivery_uuid: UUID,
    trusted_time: datetime,
) -> PreparedInventory:
    return _prepare_snapshot(
        raw_body=raw_body, organization_uuid=organization_uuid,
        delivery_uuid=delivery_uuid, trusted_time=trusted_time, model=InventorySnapshot,
    )


def prepare_service_inventory_v2(
    *, raw_body: bytes, organization_uuid: UUID, delivery_uuid: UUID,
    trusted_time: datetime,
) -> PreparedInventory:
    return _prepare_snapshot(
        raw_body=raw_body, organization_uuid=organization_uuid,
        delivery_uuid=delivery_uuid, trusted_time=trusted_time, model=ServiceSnapshot,
    )

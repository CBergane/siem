"""Pure single-message generic v2 preparation, without HTTP or persistence."""
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from uuid import UUID

from apps.ingest.inventory_v2 import InventoryValidationError, _load_json
from apps.ingest.logs_v2 import (
    LogValidationError, _field_error, _parse_decision, _parse_fail2ban, _parse_line,
    _timestamp,
)
from apps.logs.models import SecurityLog


@dataclass(frozen=True)
class PreparedGenericLog:
    log: SecurityLog
    response_body: bytes
    server_name: str
    http_status: int = 201


def prepare_generic_log_v2(
    *, raw_body: bytes, organization_uuid: UUID, delivery_uuid: UUID,
    trusted_time: datetime,
) -> PreparedGenericLog:
    if (not isinstance(raw_body, bytes) or not isinstance(organization_uuid, UUID)
            or not isinstance(delivery_uuid, UUID) or delivery_uuid.version != 4
            or not isinstance(trusted_time, datetime)):
        raise ValueError("Invalid log preparation input")
    try:
        if trusted_time.utcoffset() is None:
            raise ValueError
        default_time = trusted_time.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ValueError("Invalid log preparation input") from None

    try:
        data = _load_json(raw_body)
    except InventoryValidationError as error:
        raise LogValidationError(error.code) from None
    source_type = data.get("source_type")
    if not isinstance(source_type, str) or source_type not in ("nginx", "haproxy", "crowdsec", "fail2ban"):
        raise LogValidationError()
    server_name = data.get("server_name", "unknown")
    if not isinstance(server_name, str) or not 1 <= len(server_name) <= 255:
        raise LogValidationError()
    message = data.get("message")
    if source_type == "crowdsec":
        if (not isinstance(message, dict) or "value" not in message
                or "type" not in message or "decisions" in message):
            raise LogValidationError()
        fields = _parse_decision(message)
    else:
        if not isinstance(message, str) or not message.strip():
            raise LogValidationError()
        fields = (_parse_fail2ban(message) if source_type == "fail2ban"
                  else _parse_line(message, source_type))
    if fields is None:
        raise LogValidationError()
    try:
        fields["timestamp"] = (default_time if fields["timestamp"] is None else
                               _timestamp(fields["timestamp"], source_type))
    except (ValueError, OverflowError):
        raise LogValidationError() from None
    fields.update(source_type=source_type, source_host=server_name)
    if _field_error(fields):
        raise LogValidationError()
    if source_type in ("nginx", "haproxy"):
        status = fields["status_code"]
        if status >= 500:
            action, severity = "deny", "high"
        elif status == 403:
            action, severity = "deny", "medium"
        elif status == 429:
            action, severity = "rate_limit", "medium"
        elif status >= 400:
            action, severity = "deny", "low"
        else:
            action, severity = "allow", "low"
        fields.update(action=action, severity=severity)
    log = SecurityLog(
        organization_id=organization_uuid, created_at=default_time, updated_at=default_time,
        **fields,
    )
    response_body = json.dumps({
        "delivery_id": str(delivery_uuid), "result": "accepted", "accepted_count": 1,
        "rejected": [], "log_id": str(log.id),
    }, separators=(",", ":")).encode("utf-8")
    if len(response_body) > 65536:
        raise RuntimeError("Generic log acknowledgment too large")
    return PreparedGenericLog(log, response_body, server_name)

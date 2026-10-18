"""Pure dedicated v2 log preparation, disconnected from HTTP and persistence."""
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address
import json
import re
from uuid import UUID

from django.utils.timezone import get_default_timezone

from apps.ingest.inventory_v2 import InventoryValidationError, _load_json
from apps.logs.models import SecurityLog


class LogValidationError(ValueError):
    def __init__(self, code="invalid_payload"):
        self.code = code
        self.http_status = 413 if code == "payload_too_large" else 400
        super().__init__(code)


@dataclass(frozen=True)
class RejectedMember:
    index: int
    code: str


@dataclass(frozen=True)
class PreparedLogs:
    logs: tuple[SecurityLog, ...]
    response_body: bytes
    rejected: tuple[RejectedMember, ...]
    server_name: str
    http_status: int = 202


_NGINX = re.compile(
    r'(?P<src_ip>\S+)\s+-\s+(?P<remote_user>\S+)\s+'
    r'\[(?P<timestamp>[^\]]*)\]\s+"(?P<request>[^"]*)"\s+'
    r'(?P<status_code>-?\d+)\s+(?P<bytes_sent>-?\d+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
)
_HAPROXY = re.compile(
    r'(?P<src_ip>\S+):(?P<src_port>-?\d+)\s+'
    r'\[(?P<timestamp>[^\]]*)\]\s+(?P<frontend>\S+)\s+'
    r'(?P<backend_server>\S+)\s+'
    r'(?P<tq>-?\d+)/(?P<tw>-?\d+)/(?P<tc>-?\d+)/(?P<tr>-?\d+)/(?P<tt>-?\d+)\s+'
    r'(?P<status_code>-?\d+)\s+(?P<bytes_sent>-?\d+)\s'
    r'[^"\r\n]*"(?P<request>[^"]*)"'
)
_TIME = re.compile(
    r'\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}'
    r'(?P<fraction>\.\d{1,6})?(?: (?P<offset>[+-]\d{4}|Z))?'
)


def _parse_line(raw_log, source_type):
    pattern = _NGINX if source_type == "nginx" else _HAPROXY
    match = pattern.fullmatch(raw_log.strip())
    if match is None:
        return None
    data = match.groupdict()
    request = data["request"].split(" ")
    fields = {
        "timestamp": data["timestamp"], "src_ip": data["src_ip"],
        "method": request[0], "path": request[1] if len(request) > 1 else "",
        "status_code": data["status_code"], "bytes_sent": data["bytes_sent"],
        "raw_log": raw_log.strip() if source_type == "nginx" else raw_log,
    }
    if source_type == "nginx":
        agent = data["user_agent"]
        fields.update(
            user_agent="" if agent in (None, "-") else agent,
            metadata={"remote_user": "" if data["remote_user"] == "-" else data["remote_user"],
                      "request_full": data["request"]},
        )
    else:
        backend, separator, server = data["backend_server"].rpartition("/")
        if not separator or not backend or not server:
            return None
        fields.update(
            src_port=data["src_port"],
            metadata={"frontend": data["frontend"], "backend": backend,
                      "timings": {key: data[key] for key in ("tq", "tw", "tc", "tr", "tt")}},
        )
    return fields


def _timestamp(value, source_type):
    match = _TIME.fullmatch(value)
    if match is None or (source_type == "nginx" and match["fraction"]):
        raise ValueError
    time_format = "%d/%b/%Y:%H:%M:%S"
    if match["fraction"]:
        time_format += ".%f"
    if match["offset"]:
        time_format += " %z"
    timestamp = datetime.strptime(value, time_format)
    if timestamp.tzinfo is None:
        local = get_default_timezone()
        timestamp = timestamp.replace(tzinfo=local)
        # Different fold offsets identify both ambiguous and nonexistent local times.
        if timestamp.utcoffset() != timestamp.replace(fold=1).utcoffset():
            raise ValueError
    return timestamp.astimezone(timezone.utc).replace(microsecond=0)


def _field_error(fields):
    # Check all lengths first to preserve precedence over other field failures.
    for name, value in fields.items():
        field = SecurityLog._meta.get_field(name)
        if field.max_length and isinstance(value, str) and len(value) > field.max_length:
            return "field_too_long"
    for name, value in fields.items():
        field = SecurityLog._meta.get_field(name)
        if field.get_internal_type() in ("CharField", "TextField", "GenericIPAddressField"):
            if not isinstance(value, str):
                return "invalid_field"
        if field.choices and value not in dict(field.choices):
            return "invalid_field"
    try:
        if "%" in fields["src_ip"]:
            raise ValueError
        ip_address(fields["src_ip"])
        for name, maximum in (("status_code", 2**31 - 1), ("bytes_sent", 2**63 - 1),
                              ("src_port", 65535)):
            if name in fields:
                number = int(fields[name])
                if not 0 <= number <= maximum:
                    raise ValueError
                fields[name] = number
        if "timings" in fields["metadata"]:
            fields["metadata"]["timings"] = {
                name: int(value) for name, value in fields["metadata"]["timings"].items()
            }
    except (ValueError, OverflowError):
        return "invalid_field"
    return None


def _prepare_logs(*, raw_body, organization_uuid, delivery_uuid, trusted_time, source_type):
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
    if ("log" in data) == ("logs" in data):
        raise LogValidationError()
    members = [data["log"]] if "log" in data else data["logs"]
    if not isinstance(members, list) or not members:
        raise LogValidationError()
    if len(members) > 1000:
        raise LogValidationError("payload_too_large")
    server_name = data.get("server_name", "unknown")
    if not isinstance(server_name, str) or not 1 <= len(server_name) <= 255:
        raise LogValidationError()

    logs, rejected = [], []
    for index, member in enumerate(members):
        if not isinstance(member, str) or not member.strip():
            rejected.append(RejectedMember(index, "invalid_member"))
            continue
        fields = _parse_line(member, source_type)
        if fields is None:
            rejected.append(RejectedMember(index, "parse_error"))
            continue
        try:
            fields["timestamp"] = _timestamp(fields["timestamp"], source_type)
        except (ValueError, OverflowError):
            rejected.append(RejectedMember(index, "invalid_timestamp"))
            continue
        fields.update(source_type=source_type, source_host=server_name)
        error = _field_error(fields)
        if error:
            rejected.append(RejectedMember(index, error))
            continue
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
        logs.append(SecurityLog(
            organization_id=organization_uuid, created_at=default_time, updated_at=default_time,
            action=action, severity=severity, **fields,
        ))

    result = "partial" if logs and rejected else "accepted" if logs else "rejected"
    response_body = json.dumps({
        "delivery_id": str(delivery_uuid), "result": result, "accepted_count": len(logs),
        "rejected": [{"index": item.index, "code": item.code} for item in rejected],
    }, separators=(",", ":")).encode("utf-8")
    if len(response_body) > 65536:
        raise RuntimeError("Log acknowledgment too large")
    return PreparedLogs(tuple(logs), response_body, tuple(rejected), server_name)


def prepare_nginx_v2(
    *, raw_body: bytes, organization_uuid: UUID, delivery_uuid: UUID,
    trusted_time: datetime,
) -> PreparedLogs:
    return _prepare_logs(
        raw_body=raw_body, organization_uuid=organization_uuid,
        delivery_uuid=delivery_uuid, trusted_time=trusted_time, source_type="nginx",
    )


def prepare_haproxy_v2(
    *, raw_body: bytes, organization_uuid: UUID, delivery_uuid: UUID,
    trusted_time: datetime,
) -> PreparedLogs:
    return _prepare_logs(
        raw_body=raw_body, organization_uuid=organization_uuid,
        delivery_uuid=delivery_uuid, trusted_time=trusted_time, source_type="haproxy",
    )

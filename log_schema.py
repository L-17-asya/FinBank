from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple
import uuid

REQUIRED_FIELDS = ["timestamp", "log_id", "service", "severity", "message"]
SUPPORTED_SEVERITIES = {"INFO", "WARNING", "ERROR", "CRITICAL"}
SUPPORTED_ENVIRONMENTS = {"production", "staging", "development", "testing"}

CANONICAL_SERVICES = {
    "authentication-service": "Authentication",
    "payment-service": "Payment",
    "user-service": "User",
    "order-service": "Order",
    "notification-service": "Notification",
    "database-service": "Database",
}

SENSITIVE_KEYS = {"password", "token", "secret", "api_key", "authorization", "card_number", "cvv", "ssn"}


def redact_sensitive(obj: Any) -> Any:
    """Recursively redact sensitive keys from metadata dictionaries."""
    if isinstance(obj, dict):
        return {
            k: ("[REDACTED]" if str(k).lower() in SENSITIVE_KEYS else redact_sensitive(v))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [redact_sensitive(item) for item in obj]
    return obj


def normalize_timestamp(ts: Any) -> str:
    """Parse and normalize timestamp to ISO-8601 UTC string."""
    if not ts or not isinstance(ts, str):
        raise ValueError("timestamp must be a non-empty ISO-8601 string")
    cleaned = ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")


def normalize_service_name(service: str) -> str:
    s = service.strip().lower().replace("_", "-").replace(" ", "-")
    aliases = {
        "auth": "authentication-service",
        "authentication": "authentication-service",
        "auth-service": "authentication-service",
        "pay": "payment-service",
        "payment": "payment-service",
        "payments": "payment-service",
        "user": "user-service",
        "users": "user-service",
        "order": "order-service",
        "orders": "order-service",
        "notify": "notification-service",
        "notification": "notification-service",
        "notifications": "notification-service",
        "db": "database-service",
        "database": "database-service",
        "postgres": "database-service",
    }
    return aliases.get(s, s)


def validate_and_normalize_log(record: Any) -> Tuple[bool, Dict[str, Any] | None, List[str]]:
    """Validate incoming JSON log record against canonical schema and return normalized dict."""
    errors: List[str] = []

    if not isinstance(record, dict):
        return False, None, ["Log record must be a JSON object"]

    for field in REQUIRED_FIELDS:
        if field not in record or record[field] is None or str(record[field]).strip() == "":
            errors.append(f"Missing required field: '{field}'")

    severity = str(record.get("severity", "")).strip().upper()
    if severity and severity not in SUPPORTED_SEVERITIES:
        errors.append(
            f"Invalid severity '{record.get('severity')}'. Supported: {', '.join(sorted(SUPPORTED_SEVERITIES))}"
        )

    normalized_ts = None
    if record.get("timestamp"):
        try:
            normalized_ts = normalize_timestamp(record["timestamp"])
        except Exception as exc:
            errors.append(f"Invalid timestamp '{record.get('timestamp')}': {exc}")

    if errors:
        return False, None, errors

    raw_service = str(record["service"])
    service = normalize_service_name(raw_service)
    env = str(record.get("environment", "production")).strip().lower()
    if env not in SUPPORTED_ENVIRONMENTS:
        env = "production"

    metadata = record.get("metadata", {})
    if not isinstance(metadata, dict):
        metadata = {"raw": str(metadata)}
    metadata = redact_sensitive(metadata)

    normalized = {
        "timestamp": normalized_ts,
        "log_id": str(record.get("log_id") or f"LOG-{uuid.uuid4().hex[:8].upper()}").strip(),
        "service": service,
        "environment": env,
        "severity": severity,
        "error_code": str(record.get("error_code", "NONE")).strip().upper() or "NONE",
        "message": str(record["message"]).strip(),
        "trace_id": str(record.get("trace_id") or f"TRACE-{uuid.uuid4().hex[:8].upper()}").strip(),
        "host": str(record.get("host", "ec2-instance-01")).strip(),
        "metadata": metadata,
    }
    return True, normalized, []

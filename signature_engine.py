import re
from collections import defaultdict
from typing import Any, Dict, List


def normalize_message_for_signature(message: str) -> str:
    """Strip dynamic IDs, numbers, IPs, and UUIDs to form a stable error signature."""
    s = message.strip().lower()
    s = re.sub(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", "<uuid>", s)
    s = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "<ip>", s)
    s = re.sub(r"\b(?:log|trace|req|usr|ord|pay)[-_]?\d+\b", "<id>", s)
    s = re.sub(r"\b\d+\b", "<n>", s)
    s = re.sub(r"\s+", " ", s)
    return s


def build_signature_id(service: str, taxonomy: str, error_code: str, message: str) -> str:
    if error_code and error_code not in ("NONE", "UNKNOWN"):
        code_part = re.sub(r"[^A-Z0-9_]", "_", error_code.upper())
        return f"{taxonomy}_{code_part}" if taxonomy != "UNKNOWN_ERROR" else f"{service.upper().replace('-', '_')}_{code_part}"
    norm = normalize_message_for_signature(message)
    slug = re.sub(r"[^a-z0-9]+", "_", norm).strip("_").upper()[:36]
    return f"{taxonomy}_{slug}" if slug else taxonomy


def detect_recurring_errors(logs: List[Dict[str, Any]], min_occurrences: int = 2) -> List[Dict[str, Any]]:
    """Group error/critical/warning logs by normalized signature and calculate recurrence metrics."""
    error_logs = [l for l in logs if l.get("severity") in ("WARNING", "ERROR", "CRITICAL")]
    total_errors = len(error_logs) or 1

    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for log in error_logs:
        taxonomy = log.get("error_taxonomy", "UNKNOWN_ERROR")
        error_code = log.get("error_code", "NONE")
        sig = build_signature_id(log.get("service", "unknown"), taxonomy, error_code, log.get("message", ""))
        groups[sig].append(log)

    signatures: List[Dict[str, Any]] = []
    for sig_id, items in groups.items():
        if len(items) < min_occurrences:
            continue
        items_sorted = sorted(items, key=lambda x: x.get("timestamp", ""))
        affected_services = sorted({i.get("service", "unknown") for i in items})
        severities = [i.get("severity", "ERROR") for i in items]
        top_severity = (
            "CRITICAL" if "CRITICAL" in severities
            else "ERROR" if "ERROR" in severities
            else "WARNING"
        )
        signatures.append({
            "signature_id": sig_id,
            "error_taxonomy": items_sorted[0].get("error_taxonomy", "UNKNOWN_ERROR"),
            "error_code": items_sorted[0].get("error_code", "NONE"),
            "sample_message": items_sorted[0].get("message", ""),
            "service": affected_services[0],
            "affected_services": affected_services,
            "severity": top_severity,
            "occurrence_count": len(items),
            "recurrence_percent": round((len(items) / total_errors) * 100, 1),
            "first_seen": items_sorted[0].get("timestamp", ""),
            "last_seen": items_sorted[-1].get("timestamp", ""),
            "log_ids": [i.get("log_id") for i in items_sorted[-10:]],
        })

    signatures.sort(key=lambda x: x["occurrence_count"], reverse=True)
    return signatures

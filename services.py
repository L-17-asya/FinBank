from collections import Counter, defaultdict
from flask import Blueprint, jsonify
from services.dynamodb_service import db_service

services_bp = Blueprint("services", __name__, url_prefix="/api/services")

EXPECTED_SERVICES = [
    ("authentication-service", "Authentication Service"),
    ("payment-service", "Payment Service"),
    ("user-service", "User Service"),
    ("order-service", "Order Service"),
    ("notification-service", "Notification Service"),
    ("database-service", "Database Service"),
]


@services_bp.route("", methods=["GET"])
def list_services():
    logs = db_service.get_logs()
    by_svc = defaultdict(list)
    for l in logs:
        by_svc[l.get("service", "unknown")].append(l)

    result = []
    for key, label in EXPECTED_SERVICES:
        items = by_svc.get(key, [])
        total = len(items)
        err_count = sum(1 for i in items if i.get("severity") in ("ERROR", "CRITICAL"))
        crit_count = sum(1 for i in items if i.get("severity") == "CRITICAL")
        warn_count = sum(1 for i in items if i.get("severity") == "WARNING")
        err_rate = round((err_count / total) * 100, 1) if total else 0.0
        err_codes = Counter(i.get("error_code") for i in items if i.get("error_code") not in (None, "", "NONE"))
        last_activity = items[0].get("timestamp") if items else None

        if total == 0:
            health = "IDLE"
        elif crit_count >= 3 or err_rate >= 40:
            health = "CRITICAL"
        elif err_rate >= 15 or warn_count >= 5:
            health = "DEGRADED"
        else:
            health = "HEALTHY"

        result.append({
            "service_id": key,
            "name": label,
            "health": health,
            "total_logs": total,
            "error_count": err_count,
            "critical_count": crit_count,
            "warning_count": warn_count,
            "error_rate_percent": err_rate,
            "last_activity": last_activity,
            "most_common_error": err_codes.most_common(1)[0][0] if err_codes else "None",
        })
    return jsonify({"services": result}), 200

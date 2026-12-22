import random
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

SERVICES = [
    "authentication-service",
    "payment-service",
    "user-service",
    "order-service",
    "notification-service",
    "database-service",
]

NORMAL_MESSAGES = {
    "authentication-service": ("User logged in successfully", "/api/login", 200),
    "payment-service": ("Payment authorized and settled", "/api/payments/charge", 200),
    "user-service": ("User profile fetched successfully", "/api/users/profile", 200),
    "order-service": ("Order created and queued", "/api/orders", 201),
    "notification-service": ("Email notification delivered", "/api/notifications/send", 200),
    "database-service": ("Read query executed in 14ms", "/db/query", 200),
}

ERROR_TEMPLATES = [
    ("authentication-service", "ERROR", "AUTH_401", "Authentication failed: invalid credentials", "/api/login", 401),
    ("authentication-service", "WARNING", "AUTH_403", "Access denied: insufficient role permissions", "/api/admin/settings", 403),
    ("payment-service", "ERROR", "PAY_DECLINED", "Payment processing failure: card declined by gateway", "/api/payments/charge", 402),
    ("payment-service", "CRITICAL", "PAY_500", "Payment processing failure: gateway timeout", "/api/payments/webhook", 500),
    ("database-service", "ERROR", "DB_TIMEOUT", "Database connection timeout after 5000ms", "/db/pool", 504),
    ("database-service", "CRITICAL", "DB_CONN_ERR", "Database connection failed: pool exhausted", "/db/connect", 503),
    ("user-service", "WARNING", "VAL_400", "Validation failed: missing required email field", "/api/users/update", 400),
    ("order-service", "ERROR", "API_500", "Internal server error while creating order", "/api/orders", 500),
    ("notification-service", "WARNING", "NET_TIMEOUT", "Network error: SMTP gateway timeout", "/api/notifications/email", 504),
]


def generate_sample_logs(count: int = 120) -> List[Dict[str, Any]]:
    """Generate realistic structured JSON logs including recurring errors and an error spike."""
    now = datetime.now(timezone.utc)
    logs: List[Dict[str, Any]] = []

    # First 70 logs spread over last 4 hours (mostly healthy + some warnings/errors)
    for i in range(max(0, count - 50)):
        ts = now - timedelta(minutes=random.randint(15, 240))
        if random.random() < 0.68:
            svc = random.choice(SERVICES)
            msg, endpoint, status = NORMAL_MESSAGES[svc]
            logs.append({
                "timestamp": ts.isoformat().replace("+00:00", "Z"),
                "log_id": f"LOG{1000 + i}",
                "service": svc,
                "environment": random.choice(["production", "production", "staging"]),
                "severity": "INFO",
                "error_code": "NONE",
                "message": msg,
                "trace_id": f"TRACE{2000 + i}",
                "host": random.choice(["ec2-instance-01", "ec2-instance-02"]),
                "metadata": {"endpoint": endpoint, "status_code": status, "latency_ms": random.randint(12, 180)},
            })
        else:
            svc, sev, code, msg, endpoint, status = random.choice(ERROR_TEMPLATES)
            logs.append({
                "timestamp": ts.isoformat().replace("+00:00", "Z"),
                "log_id": f"LOG{1000 + i}",
                "service": svc,
                "environment": "production",
                "severity": sev,
                "error_code": code,
                "message": msg,
                "trace_id": f"TRACE{2000 + i}",
                "host": random.choice(["ec2-instance-01", "ec2-instance-02"]),
                "metadata": {"endpoint": endpoint, "status_code": status},
            })

    # Recent 50 logs within last 4 minutes including recurring DB & payment spike
    base_idx = max(0, count - 50)
    for j in range(50):
        ts = now - timedelta(seconds=random.randint(5, 230))
        if j < 18:
            svc, sev, code, msg, endpoint, status = (
                "database-service",
                "CRITICAL" if j % 3 == 0 else "ERROR",
                "DB_TIMEOUT",
                "Database connection timeout after 5000ms",
                "/db/pool",
                504,
            )
            trace_id = f"TRACE-DB-SPIKE-{j // 3}"
        elif j < 26:
            svc, sev, code, msg, endpoint, status = (
                "payment-service",
                "CRITICAL" if j % 4 == 0 else "ERROR",
                "PAY_500",
                "Payment processing failure: gateway timeout",
                "/api/payments/charge",
                500,
            )
            trace_id = f"TRACE-PAY-{j}"
        elif j < 35:
            svc, sev, code, msg, endpoint, status = (
                "authentication-service",
                "ERROR",
                "AUTH_401",
                "Authentication failed: invalid credentials",
                "/api/login",
                401,
            )
            trace_id = f"TRACE-AUTH-{j}"
        else:
            svc = random.choice(SERVICES)
            msg, endpoint, status = NORMAL_MESSAGES[svc]
            sev, code = "INFO", "NONE"
            trace_id = f"TRACE{3000 + j}"

        logs.append({
            "timestamp": ts.isoformat().replace("+00:00", "Z"),
            "log_id": f"LOG{1000 + base_idx + j}",
            "service": svc,
            "environment": "production",
            "severity": sev,
            "error_code": code,
            "message": msg,
            "trace_id": trace_id,
            "host": "ec2-instance-01",
            "metadata": {"endpoint": endpoint, "status_code": status},
        })

    return logs


def generate_demo_incident_logs(count: int = 24) -> List[Dict[str, Any]]:
    """Generate a concentrated Database Connection Failure incident burst."""
    now = datetime.now(timezone.utc)
    burst_id = uuid.uuid4().hex[:4].upper()
    logs: List[Dict[str, Any]] = []
    for i in range(count):
        ts = now - timedelta(seconds=(count - i) * 5)
        is_crit = i % 3 == 0
        logs.append({
            "timestamp": ts.isoformat().replace("+00:00", "Z"),
            "log_id": f"DEMO-{burst_id}-{i:03d}",
            "service": "database-service",
            "environment": "production",
            "severity": "CRITICAL" if is_crit else "ERROR",
            "error_code": "DB_CONN_ERR" if is_crit else "DB_TIMEOUT",
            "message": "Database connection failed: pool exhausted" if is_crit else "Database connection timeout after 5000ms",
            "trace_id": f"TRACE-DEMO-{burst_id}-{i // 4}",
            "host": "ec2-instance-01",
            "metadata": {"endpoint": "/db/pool", "status_code": 503 if is_crit else 504, "pool_active": 100, "pool_max": 100},
        })
    return logs

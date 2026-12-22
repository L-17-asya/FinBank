import re
from typing import Any, Dict, List

DEFAULT_CLASSIFICATION_RULES: List[Dict[str, Any]] = [
    {
        "taxonomy": "AUTHENTICATION_FAILURE",
        "error_codes": ["AUTH_401", "AUTH_INVALID", "LOGIN_FAILED", "TOKEN_EXPIRED"],
        "status_codes": [401],
        "patterns": ["authentication failed", "invalid credentials", "login failed", "token expired", "unauthorized"],
        "services": ["authentication-service"],
    },
    {
        "taxonomy": "AUTHORIZATION_FAILURE",
        "error_codes": ["AUTH_403", "FORBIDDEN", "ACCESS_DENIED", "RBAC_DENIED"],
        "status_codes": [403],
        "patterns": ["access denied", "forbidden", "insufficient permission", "not authorized", "role denied"],
        "services": ["authentication-service", "user-service"],
    },
    {
        "taxonomy": "DATABASE_CONNECTION_ERROR",
        "error_codes": ["DB_CONN_ERR", "DB_CONN_REFUSED", "DB_POOL_EXHAUSTED", "DB_503"],
        "status_codes": [],
        "patterns": ["database connection failed", "connection refused", "cannot connect to database", "pool exhausted", "lost connection"],
        "services": ["database-service"],
    },
    {
        "taxonomy": "DATABASE_TIMEOUT",
        "error_codes": ["DB_TIMEOUT", "DB_CONNECTION_TIMEOUT", "QUERY_TIMEOUT"],
        "status_codes": [],
        "patterns": ["database connection timeout", "query timeout", "db timeout", "deadlock", "lock wait timeout"],
        "services": ["database-service"],
    },
    {
        "taxonomy": "PAYMENT_FAILURE",
        "error_codes": ["PAY_500", "PAY_DECLINED", "PAY_GATEWAY_ERR", "PAYMENT_TIMEOUT"],
        "status_codes": [402],
        "patterns": ["payment failed", "payment processing failure", "card declined", "gateway error", "charge failed"],
        "services": ["payment-service"],
    },
    {
        "taxonomy": "NETWORK_ERROR",
        "error_codes": ["NET_ERR", "NET_TIMEOUT", "DNS_FAIL", "SOCKET_ERR", "BAD_GATEWAY"],
        "status_codes": [502, 504],
        "patterns": ["network error", "connection reset", "dns resolution", "bad gateway", "gateway timeout", "unreachable"],
        "services": [],
    },
    {
        "taxonomy": "RESOURCE_EXHAUSTION",
        "error_codes": ["OOM", "CPU_HIGH", "DISK_FULL", "RATE_LIMIT", "MEM_ERR"],
        "status_codes": [429, 507],
        "patterns": ["out of memory", "disk full", "cpu threshold", "memory exhausted", "rate limit", "too many requests"],
        "services": [],
    },
    {
        "taxonomy": "VALIDATION_ERROR",
        "error_codes": ["VAL_400", "BAD_REQUEST", "SCHEMA_ERR", "INVALID_INPUT"],
        "status_codes": [400, 422],
        "patterns": ["validation failed", "invalid input", "missing field", "malformed", "schema error"],
        "services": ["user-service", "order-service"],
    },
    {
        "taxonomy": "API_FAILURE",
        "error_codes": ["API_500", "API_ERR", "UPSTREAM_ERR", "SERVICE_UNAVAILABLE"],
        "status_codes": [500, 503],
        "patterns": ["api failure", "internal server error", "endpoint failed", "upstream error", "service unavailable"],
        "services": [],
    },
]

SERVICE_DISPLAY_MAP = {
    "authentication-service": "Authentication",
    "payment-service": "Payment",
    "user-service": "User",
    "order-service": "Order",
    "notification-service": "Notification",
    "database-service": "Database",
}


class ClassificationEngine:
    """Deterministic rule-based log classification engine."""

    def __init__(self, rules: List[Dict[str, Any]] | None = None):
        self.rules = rules or DEFAULT_CLASSIFICATION_RULES

    def classify_service(self, service: str) -> str:
        key = service.lower().strip()
        if key in SERVICE_DISPLAY_MAP:
            return SERVICE_DISPLAY_MAP[key]
        return key.replace("-service", "").replace("-", " ").title()

    def classify_taxonomy(self, log: Dict[str, Any]) -> str:
        severity = log.get("severity", "INFO").upper()
        if severity == "INFO":
            return "NORMAL_EVENT"

        error_code = str(log.get("error_code", "")).upper()
        message = str(log.get("message", "")).lower()
        status_code = log.get("metadata", {}).get("status_code")
        try:
            status_code = int(status_code) if status_code is not None else None
        except (ValueError, TypeError):
            status_code = None

        # 1. Exact error code match
        for rule in self.rules:
            if error_code and error_code in rule["error_codes"]:
                return rule["taxonomy"]

        # 2. Message pattern match
        for rule in self.rules:
            for pattern in rule["patterns"]:
                if re.search(re.escape(pattern), message):
                    return rule["taxonomy"]

        # 3. HTTP status code match
        if status_code is not None:
            for rule in self.rules:
                if status_code in rule["status_codes"]:
                    return rule["taxonomy"]

        return "UNKNOWN_ERROR"

    def classify_log(self, log: Dict[str, Any]) -> Dict[str, Any]:
        enriched = dict(log)
        enriched["severity"] = str(log.get("severity", "INFO")).upper()
        enriched["service_category"] = self.classify_service(log.get("service", "unknown"))
        enriched["error_taxonomy"] = self.classify_taxonomy(enriched)
        return enriched


classification_engine = ClassificationEngine()

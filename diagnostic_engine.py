from datetime import datetime, timezone
from typing import Any, Dict, List

DIAGNOSTIC_KNOWLEDGE_BASE: Dict[str, Dict[str, Any]] = {
    "DATABASE_CONNECTION_ERROR": {
        "title": "Database Connection Failure",
        "suspected_root_cause": "Rule-based suspected cause: Database service may be unavailable, unreachable, or exhausting connection pool slots.",
        "actions": [
            "Verify database server availability and health checks.",
            "Check database connection pool limits and active connections.",
            "Inspect VPC security groups and network routes between services and database.",
            "Review recent database configuration or credential changes.",
        ],
    },
    "DATABASE_TIMEOUT": {
        "title": "Database Connection / Query Timeout",
        "suspected_root_cause": "Rule-based suspected cause: Slow queries, lock contention, or network latency may be causing database timeouts.",
        "actions": [
            "Inspect slow query logs and missing database indexes.",
            "Check for long-running transactions or deadlocks.",
            "Verify connection pool wait timeout settings.",
            "Monitor database CPU, memory, and IOPS utilization.",
        ],
    },
    "AUTHENTICATION_FAILURE": {
        "title": "Repeated Authentication Failures",
        "suspected_root_cause": "Rule-based suspected cause: Expired signing keys, misconfigured auth provider, or repeated invalid login attempts.",
        "actions": [
            "Verify JWT/token signing secrets and expiration settings.",
            "Inspect source IPs for potential credential-stuffing attempts.",
            "Check identity provider connectivity and clock skew.",
            "Review rate-limiting rules on /api/login.",
        ],
    },
    "AUTHORIZATION_FAILURE": {
        "title": "Authorization / Permission Denied Spike",
        "suspected_root_cause": "Rule-based suspected cause: Recent IAM/RBAC policy changes may have revoked required service or user permissions.",
        "actions": [
            "Audit recent role and permission policy updates.",
            "Verify user claims and scope mappings in auth tokens.",
            "Check least-privilege IAM role bindings.",
        ],
    },
    "PAYMENT_FAILURE": {
        "title": "Payment Processing Failure",
        "suspected_root_cause": "Rule-based suspected cause: Downstream payment gateway outage, API timeout, or invalid merchant configuration.",
        "actions": [
            "Check payment gateway status page and API latency.",
            "Verify API keys, webhook signatures, and retry queues.",
            "Inspect failed transaction payloads for validation mismatches.",
            "Enable circuit breaker or fallback payment notification.",
        ],
    },
    "NETWORK_ERROR": {
        "title": "Network Connectivity / Gateway Error",
        "suspected_root_cause": "Rule-based suspected cause: Upstream service timeout, DNS resolution error, or transient network interruption.",
        "actions": [
            "Verify DNS resolution and load balancer target health.",
            "Inspect ingress/egress security group rules.",
            "Review upstream service timeouts and retry backoff settings.",
        ],
    },
    "RESOURCE_EXHAUSTION": {
        "title": "Compute / Memory Resource Exhaustion",
        "suspected_root_cause": "Rule-based suspected cause: Memory leak, unbounded request queue, or insufficient EC2 instance capacity.",
        "actions": [
            "Inspect EC2 CPU, memory, and disk usage metrics.",
            "Check application logs for large payload processing or memory spikes.",
            "Consider scaling instance size or enabling auto-scaling.",
        ],
    },
    "VALIDATION_ERROR": {
        "title": "Request Payload Validation Errors",
        "suspected_root_cause": "Rule-based suspected cause: Client-side schema mismatch or missing required fields after a recent API change.",
        "actions": [
            "Compare incoming request payloads with API contract schema.",
            "Verify recent frontend or third-party client deployments.",
            "Ensure clear validation error responses are logged.",
        ],
    },
    "API_FAILURE": {
        "title": "API / Upstream Service Failure",
        "suspected_root_cause": "Rule-based suspected cause: Unhandled backend exception or degraded downstream microservice dependency.",
        "actions": [
            "Inspect stack traces for correlated trace IDs.",
            "Check health of dependent downstream microservices.",
            "Review recent application deployment changes.",
        ],
    },
}


def run_root_cause_diagnostics(
    logs: List[Dict[str, Any]],
    signatures: List[Dict[str, Any]],
    anomalies: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Deterministic rule-based root-cause diagnostic generator."""
    incidents: List[Dict[str, Any]] = []
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    # Map trace_id -> services for correlation detection
    trace_services: Dict[str, set] = {}
    for log in logs:
        tid = log.get("trace_id")
        if tid and log.get("severity") in ("ERROR", "CRITICAL"):
            trace_services.setdefault(tid, set()).add(log.get("service", "unknown"))

    for idx, sig in enumerate(signatures[:12], start=1):
        taxonomy = sig.get("error_taxonomy", "UNKNOWN_ERROR")
        kb = DIAGNOSTIC_KNOWLEDGE_BASE.get(taxonomy, {
            "title": f"Recurring Error in {sig.get('service', 'unknown')}",
            "suspected_root_cause": "Rule-based suspected cause: Repeated unhandled error pattern detected across recent logs. Further inspection required.",
            "actions": [
                "Inspect full JSON payloads for affected log IDs.",
                "Correlate timestamps with recent deployments or config updates.",
                "Add a specific classification rule for this error signature.",
            ],
        })

        matching_logs = [
            l for l in logs
            if l.get("service") == sig.get("service")
            and l.get("error_taxonomy") == taxonomy
            and l.get("severity") in ("ERROR", "CRITICAL", "WARNING")
        ]
        correlated_traces = [
            tid for tid in {l.get("trace_id") for l in matching_logs if l.get("trace_id")}
            if len(trace_services.get(tid, set())) > 1
        ]

        evidence = [
            f"{sig['occurrence_count']} occurrences of signature {sig['signature_id']} in {sig['service']}.",
            f"First seen: {sig['first_seen']} | Last seen: {sig['last_seen']}.",
        ]
        if correlated_traces:
            evidence.append(f"Correlated cross-service trace IDs: {', '.join(correlated_traces[:3])}.")
        if matching_logs:
            evidence.append(f"Sample message: \"{matching_logs[-1].get('message', '')}\"")

        incident_id = f"INC-{taxonomy[:6]}-{idx:03d}"
        incidents.append({
            "incident_id": incident_id,
            "title": kb["title"],
            "service": sig["service"],
            "affected_services": sig.get("affected_services", [sig["service"]]),
            "severity": sig["severity"],
            "error_signature": sig["signature_id"],
            "error_taxonomy": taxonomy,
            "occurrence_count": sig["occurrence_count"],
            "first_occurrence": sig["first_seen"],
            "last_occurrence": sig["last_seen"],
            "suspected_root_cause": kb["suspected_root_cause"],
            "is_confirmed": False,
            "evidence": evidence,
            "recommended_actions": kb["actions"],
            "related_log_ids": sig.get("log_ids", []),
            "status": "OPEN",
            "created_at": now_iso,
        })

    return incidents

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List


def _parse_ts(ts: str) -> datetime:
    cleaned = ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def detect_anomalies(logs: List[Dict[str, Any]], thresholds: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Rule-based anomaly detection over configurable time windows."""
    if not logs:
        return []

    window_minutes = int(thresholds.get("window_minutes", 5))
    error_threshold = int(thresholds.get("error_count_threshold", 20))
    critical_threshold = int(thresholds.get("critical_count_threshold", 5))
    rate_spike_pct = float(thresholds.get("error_rate_spike_percent", 35.0))
    auth_threshold = int(thresholds.get("auth_failure_threshold", 8))
    db_threshold = int(thresholds.get("db_failure_threshold", 6))
    payment_threshold = int(thresholds.get("payment_failure_threshold", 5))

    parsed = []
    for log in logs:
        try:
            parsed.append((_parse_ts(log["timestamp"]), log))
        except Exception:
            continue

    if not parsed:
        return []

    parsed.sort(key=lambda x: x[0])
    latest_ts = parsed[-1][0]
    window_start = latest_ts - timedelta(minutes=window_minutes)

    recent_logs = [l for dt, l in parsed if dt >= window_start]
    if not recent_logs:
        # Fallback to latest cluster of logs so demo data always shows realistic window stats
        recent_logs = [l for _, l in parsed[-min(len(parsed), 50):]]

    anomalies: List[Dict[str, Any]] = []
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    # Group by service
    by_service_all: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    by_service_recent: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for log in logs:
        by_service_all[log.get("service", "unknown")].append(log)
    for log in recent_logs:
        by_service_recent[log.get("service", "unknown")].append(log)

    for service, svc_recent in by_service_recent.items():
        svc_all = by_service_all[service]
        all_err_count = sum(1 for l in svc_all if l.get("severity") in ("ERROR", "CRITICAL"))
        normal_rate = round((all_err_count / max(len(svc_all), 1)) * 100, 1)

        recent_err_count = sum(1 for l in svc_recent if l.get("severity") in ("ERROR", "CRITICAL"))
        recent_crit_count = sum(1 for l in svc_recent if l.get("severity") == "CRITICAL")
        current_rate = round((recent_err_count / max(len(svc_recent), 1)) * 100, 1)

        # Rule 1: High ERROR/CRITICAL volume in window
        if recent_err_count >= error_threshold:
            anomalies.append({
                "anomaly_id": f"ANOM-VOL-{service.upper()}",
                "rule": "ERROR_VOLUME_SPIKE",
                "title": f"High error volume in {service}",
                "service": service,
                "severity": "CRITICAL" if recent_crit_count > 0 else "ERROR",
                "normal_error_rate": normal_rate,
                "current_error_rate": current_rate,
                "observed_count": recent_err_count,
                "threshold": error_threshold,
                "time_window": f"{window_minutes} minutes",
                "detected_at": now_iso,
                "description": f"Detected {recent_err_count} ERROR/CRITICAL logs in {window_minutes}m (threshold: {error_threshold}).",
            })

        # Rule 2: Critical error burst
        if recent_crit_count >= critical_threshold:
            anomalies.append({
                "anomaly_id": f"ANOM-CRIT-{service.upper()}",
                "rule": "CRITICAL_ERROR_BURST",
                "title": f"Unusual critical error burst in {service}",
                "service": service,
                "severity": "CRITICAL",
                "normal_error_rate": normal_rate,
                "current_error_rate": current_rate,
                "observed_count": recent_crit_count,
                "threshold": critical_threshold,
                "time_window": f"{window_minutes} minutes",
                "detected_at": now_iso,
                "description": f"Detected {recent_crit_count} CRITICAL logs in {window_minutes}m (threshold: {critical_threshold}).",
            })

        # Rule 3: Sudden error rate spike
        if current_rate >= rate_spike_pct and recent_err_count >= 4:
            anomalies.append({
                "anomaly_id": f"ANOM-RATE-{service.upper()}",
                "rule": "ERROR_RATE_SPIKE",
                "title": f"Error rate spike in {service}",
                "service": service,
                "severity": "WARNING" if current_rate < 60 else "ERROR",
                "normal_error_rate": normal_rate,
                "current_error_rate": current_rate,
                "observed_count": recent_err_count,
                "threshold": rate_spike_pct,
                "time_window": f"{window_minutes} minutes",
                "detected_at": now_iso,
                "description": f"Error rate reached {current_rate}% (threshold: {rate_spike_pct}%).",
            })

    # Rule 4: Taxonomy-specific failure rules across all logs in recent window
    tax_counts: Dict[str, int] = defaultdict(int)
    for log in recent_logs:
        if log.get("severity") in ("ERROR", "CRITICAL"):
            tax_counts[log.get("error_taxonomy", "UNKNOWN_ERROR")] += 1

    if tax_counts["AUTHENTICATION_FAILURE"] >= auth_threshold:
        anomalies.append({
            "anomaly_id": "ANOM-TAX-AUTH",
            "rule": "REPEATED_AUTH_FAILURES",
            "title": "Repeated authentication failures detected",
            "service": "authentication-service",
            "severity": "WARNING",
            "normal_error_rate": 0.0,
            "current_error_rate": round((tax_counts["AUTHENTICATION_FAILURE"] / max(len(recent_logs), 1)) * 100, 1),
            "observed_count": tax_counts["AUTHENTICATION_FAILURE"],
            "threshold": auth_threshold,
            "time_window": f"{window_minutes} minutes",
            "detected_at": now_iso,
            "description": f"{tax_counts['AUTHENTICATION_FAILURE']} authentication failures detected (possible brute-force or token issue).",
        })

    db_total = tax_counts["DATABASE_CONNECTION_ERROR"] + tax_counts["DATABASE_TIMEOUT"]
    if db_total >= db_threshold:
        anomalies.append({
            "anomaly_id": "ANOM-TAX-DB",
            "rule": "DATABASE_FAILURE_CLUSTER",
            "title": "Multiple database connection/timeout failures",
            "service": "database-service",
            "severity": "CRITICAL",
            "normal_error_rate": 0.0,
            "current_error_rate": round((db_total / max(len(recent_logs), 1)) * 100, 1),
            "observed_count": db_total,
            "threshold": db_threshold,
            "time_window": f"{window_minutes} minutes",
            "detected_at": now_iso,
            "description": f"{db_total} database connection/timeout failures detected within {window_minutes}m.",
        })

    if tax_counts["PAYMENT_FAILURE"] >= payment_threshold:
        anomalies.append({
            "anomaly_id": "ANOM-TAX-PAY",
            "rule": "CONTINUOUS_PAYMENT_FAILURES",
            "title": "Continuous payment processing failures",
            "service": "payment-service",
            "severity": "CRITICAL",
            "normal_error_rate": 0.0,
            "current_error_rate": round((tax_counts["PAYMENT_FAILURE"] / max(len(recent_logs), 1)) * 100, 1),
            "observed_count": tax_counts["PAYMENT_FAILURE"],
            "threshold": payment_threshold,
            "time_window": f"{window_minutes} minutes",
            "detected_at": now_iso,
            "description": f"{tax_counts['PAYMENT_FAILURE']} payment failures detected within {window_minutes}m.",
        })

    return anomalies

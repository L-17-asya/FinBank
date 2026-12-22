import json
import time
from datetime import datetime, timezone
from typing import Any, Dict, List

from config.settings import settings
from models.log_schema import validate_and_normalize_log
from services.anomaly_engine import detect_anomalies
from services.classification_engine import classification_engine
from services.diagnostic_engine import run_root_cause_diagnostics
from services.dynamodb_service import db_service
from services.s3_service import s3_service
from services.sns_service import sns_service
from services.signature_engine import detect_recurring_errors


def get_runtime_settings() -> Dict[str, Any]:
    if settings.SETTINGS_FILE.exists():
        try:
            data = json.loads(settings.SETTINGS_FILE.read_text(encoding="utf-8"))
            merged = dict(settings.DEFAULT_ANOMALY_THRESHOLDS)
            merged.update(data.get("anomaly_thresholds", {}))
            return {
                "anomaly_thresholds": merged,
                "auto_alerts": data.get("auto_alerts", True),
                "retention_days": data.get("retention_days", 30),
            }
        except Exception:
            pass
    return {
        "anomaly_thresholds": dict(settings.DEFAULT_ANOMALY_THRESHOLDS),
        "auto_alerts": True,
        "retention_days": 30,
    }


def save_runtime_settings(payload: Dict[str, Any]) -> Dict[str, Any]:
    current = get_runtime_settings()
    if "anomaly_thresholds" in payload and isinstance(payload["anomaly_thresholds"], dict):
        current["anomaly_thresholds"].update(payload["anomaly_thresholds"])
    if "auto_alerts" in payload:
        current["auto_alerts"] = bool(payload["auto_alerts"])
    if "retention_days" in payload:
        current["retention_days"] = max(1, min(365, int(payload["retention_days"])))
        s3_service.update_lifecycle_days(current["retention_days"])
    settings.SETTINGS_FILE.write_text(json.dumps(current, indent=2), encoding="utf-8")
    return current


def get_system_state() -> Dict[str, Any]:
    if settings.SYSTEM_STATE_FILE.exists():
        try:
            return json.loads(settings.SYSTEM_STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {
        "last_ingestion": None,
        "last_diagnostic_run": None,
        "failed_processing_count": 0,
        "total_processing_ms": 0.0,
    }


def update_system_state(**kwargs) -> None:
    state = get_system_state()
    state.update(kwargs)
    settings.SYSTEM_STATE_FILE.write_text(json.dumps(state, indent=2), encoding="utf-8")


def run_diagnostics_pipeline(emit_alerts: bool = True) -> Dict[str, Any]:
    """Execute recurring error detection, anomaly detection, root-cause diagnostics, and optional SNS alerts."""
    t0 = time.perf_counter()
    logs = db_service.get_logs()
    runtime = get_runtime_settings()

    signatures = detect_recurring_errors(logs, min_occurrences=2)
    anomalies = detect_anomalies(logs, runtime["anomaly_thresholds"])
    incidents = run_root_cause_diagnostics(logs, signatures, anomalies)

    db_service.save_signatures(signatures)
    db_service.save_incidents(incidents)

    alerts_created: List[Dict[str, Any]] = []
    if emit_alerts and runtime.get("auto_alerts", True):
        existing_alerts = db_service.get_alerts()
        recent_titles = {a.get("title") for a in existing_alerts[:20]}
        for anom in anomalies:
            if anom["severity"] in ("CRITICAL", "ERROR") and anom["title"] not in recent_titles:
                alert = sns_service.send_alert(
                    title=anom["title"],
                    service=anom["service"],
                    severity=anom["severity"],
                    alert_type=anom["rule"],
                    message=anom["description"],
                    occurrences=anom.get("observed_count", 1),
                    time_window=anom.get("time_window", "5 minutes"),
                )
                alerts_created.append(alert)

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    state = get_system_state()
    update_system_state(
        last_diagnostic_run=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        total_processing_ms=round(state.get("total_processing_ms", 0.0) + elapsed_ms, 2),
    )

    return {
        "signatures": signatures,
        "anomalies": anomalies,
        "incidents": incidents,
        "alerts_created": alerts_created,
        "processing_ms": elapsed_ms,
    }


def ingest_raw_logs(raw_records: List[Any], run_analysis: bool = True) -> Dict[str, Any]:
    """Full pipeline: validate -> normalize -> classify -> S3 -> DynamoDB -> diagnostics -> alerts."""
    t0 = time.perf_counter()
    valid_logs: List[Dict[str, Any]] = []
    rejected: List[Dict[str, Any]] = []

    for idx, rec in enumerate(raw_records):
        ok, normalized, errs = validate_and_normalize_log(rec)
        if ok and normalized:
            classified = classification_engine.classify_log(normalized)
            valid_logs.append(classified)
        else:
            rejected.append({
                "index": idx,
                "log_id": rec.get("log_id") if isinstance(rec, dict) else None,
                "errors": errs,
            })

    s3_result = {"stored": 0, "blocked": 0, "reason": None}
    if valid_logs:
        s3_result = s3_service.store_logs(valid_logs)
        db_service.put_logs(valid_logs)

    analysis_result = None
    if run_analysis and valid_logs:
        analysis_result = run_diagnostics_pipeline(emit_alerts=True)

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    state = get_system_state()
    update_system_state(
        last_ingestion=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        failed_processing_count=state.get("failed_processing_count", 0) + len(rejected),
        total_processing_ms=round(state.get("total_processing_ms", 0.0) + elapsed_ms, 2),
    )

    return {
        "total_received": len(raw_records),
        "accepted_count": len(valid_logs),
        "rejected_count": len(rejected),
        "valid_logs_preview": valid_logs[:10],
        "rejected_records": rejected[:50],
        "s3_result": s3_result,
        "analysis": {
            "signatures_count": len(analysis_result["signatures"]) if analysis_result else 0,
            "anomalies_count": len(analysis_result["anomalies"]) if analysis_result else 0,
            "incidents_count": len(analysis_result["incidents"]) if analysis_result else 0,
            "alerts_created_count": len(analysis_result["alerts_created"]) if analysis_result else 0,
        },
        "processing_ms": elapsed_ms,
    }

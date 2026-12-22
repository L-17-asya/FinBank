import csv
import io
import json
from collections import Counter, defaultdict
from flask import Blueprint, Response, jsonify, request
from services.dynamodb_service import db_service

logs_bp = Blueprint("logs", __name__, url_prefix="/api")


def _filter_logs(logs, args):
    q = (args.get("search") or "").strip().lower()
    service = (args.get("service") or "").strip().lower()
    severity = (args.get("severity") or "").strip().upper()
    error_code = (args.get("error_code") or "").strip().upper()
    env = (args.get("environment") or "").strip().lower()
    date_from = (args.get("date_from") or "").strip()
    date_to = (args.get("date_to") or "").strip()

    filtered = []
    for l in logs:
        if q and q not in l.get("log_id", "").lower() and q not in l.get("message", "").lower() and q not in l.get("error_code", "").lower():
            continue
        if service and service != "all" and l.get("service", "").lower() != service:
            continue
        if severity and severity != "ALL" and l.get("severity", "").upper() != severity:
            continue
        if error_code and error_code != "ALL" and l.get("error_code", "").upper() != error_code:
            continue
        if env and env != "all" and l.get("environment", "").lower() != env:
            continue
        if date_from and l.get("timestamp", "") < date_from:
            continue
        if date_to and l.get("timestamp", "") > date_to + "T23:59:59Z":
            continue
        filtered.append(l)

    sort_order = (args.get("sort") or "desc").lower()
    filtered.sort(key=lambda x: x.get("timestamp", ""), reverse=(sort_order != "asc"))
    return filtered


@logs_bp.route("/dashboard", methods=["GET"])
def get_dashboard():
    logs = db_service.get_logs()
    signatures = db_service.get_signatures()
    incidents = db_service.get_incidents()
    alerts = db_service.get_alerts()

    total = len(logs)
    sev_counts = Counter(l.get("severity", "INFO") for l in logs)
    svc_errors = Counter(l.get("service", "unknown") for l in logs if l.get("severity") in ("ERROR", "CRITICAL"))
    services_seen = sorted({l.get("service", "unknown") for l in logs})
    err_total = sev_counts.get("ERROR", 0) + sev_counts.get("CRITICAL", 0)
    error_rate = round((err_total / total) * 100, 1) if total else 0.0

    # Time series grouped by HH:MM bucket
    buckets = defaultdict(lambda: {"time": "", "INFO": 0, "WARNING": 0, "ERROR": 0, "CRITICAL": 0, "total": 0})
    for l in logs:
        ts = l.get("timestamp", "")
        key = ts[11:16] if len(ts) >= 16 else "00:00"
        buckets[key]["time"] = key
        sev = l.get("severity", "INFO")
        if sev in buckets[key]:
            buckets[key][sev] += 1
        buckets[key]["total"] += 1
    time_series = [buckets[k] for k in sorted(buckets.keys())][-16:]

    # Hourly trend
    hourly = defaultdict(lambda: {"hour": "", "errors": 0, "total": 0})
    for l in logs:
        ts = l.get("timestamp", "")
        hk = ts[11:13] + ":00" if len(ts) >= 13 else "00:00"
        hourly[hk]["hour"] = hk
        hourly[hk]["total"] += 1
        if l.get("severity") in ("ERROR", "CRITICAL"):
            hourly[hk]["errors"] += 1
    hourly_trend = [hourly[k] for k in sorted(hourly.keys())]

    errors_by_service = [
        {"service": svc.replace("-service", "").title(), "raw_service": svc, "errors": cnt}
        for svc, cnt in svc_errors.most_common()
    ]

    return jsonify({
        "summary": {
            "total_logs": total,
            "info_count": sev_counts.get("INFO", 0),
            "warning_count": sev_counts.get("WARNING", 0),
            "error_count": sev_counts.get("ERROR", 0),
            "critical_count": sev_counts.get("CRITICAL", 0),
            "active_services": len(services_seen),
            "error_rate_percent": error_rate,
            "most_affected_service": svc_errors.most_common(1)[0][0] if svc_errors else "None",
            "most_frequent_error": signatures[0]["signature_id"] if signatures else "None",
        },
        "severity_distribution": [
            {"name": "INFO", "value": sev_counts.get("INFO", 0), "color": "#38bdf8"},
            {"name": "WARNING", "value": sev_counts.get("WARNING", 0), "color": "#facc15"},
            {"name": "ERROR", "value": sev_counts.get("ERROR", 0), "color": "#fb923c"},
            {"name": "CRITICAL", "value": sev_counts.get("CRITICAL", 0), "color": "#f87171"},
        ],
        "time_series": time_series,
        "hourly_trend": hourly_trend,
        "errors_by_service": errors_by_service,
        "recent_critical": [l for l in logs if l.get("severity") == "CRITICAL"][:5],
        "latest_diagnostics": incidents[:4],
        "recent_activity": logs[:12],
        "recent_alerts": alerts[:5],
    }), 200


@logs_bp.route("/logs", methods=["GET"])
def list_logs():
    all_logs = db_service.get_logs()
    filtered = _filter_logs(all_logs, request.args)
    page = max(1, int(request.args.get("page", 1)))
    limit = max(1, min(200, int(request.args.get("limit", 20))))
    start = (page - 1) * limit
    end = start + limit

    facets = {
        "services": sorted({l.get("service", "") for l in all_logs if l.get("service")}),
        "error_codes": sorted({l.get("error_code", "") for l in all_logs if l.get("error_code") and l.get("error_code") != "NONE"}),
        "environments": sorted({l.get("environment", "") for l in all_logs if l.get("environment")}),
    }

    return jsonify({
        "total": len(filtered),
        "page": page,
        "limit": limit,
        "pages": max(1, (len(filtered) + limit - 1) // limit),
        "items": filtered[start:end],
        "facets": facets,
    }), 200


@logs_bp.route("/logs/export", methods=["GET"])
def export_logs():
    fmt = (request.args.get("format") or "json").lower()
    filtered = _filter_logs(db_service.get_logs(), request.args)
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(["log_id", "timestamp", "service", "environment", "severity", "error_code", "error_taxonomy", "message", "trace_id", "host"])
        for l in filtered:
            writer.writerow([
                l.get("log_id"), l.get("timestamp"), l.get("service"), l.get("environment"),
                l.get("severity"), l.get("error_code"), l.get("error_taxonomy"), l.get("message"),
                l.get("trace_id"), l.get("host"),
            ])
        return Response(
            out.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=logsight_logs.csv"},
        )
    return Response(
        json.dumps(filtered, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": "attachment; filename=logsight_logs.json"},
    )

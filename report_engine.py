import csv
import io
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List


def generate_summary_report(
    logs: List[Dict[str, Any]],
    signatures: List[Dict[str, Any]],
    anomalies: List[Dict[str, Any]],
    incidents: List[Dict[str, Any]],
    report_type: str = "daily",
    date_from: str = "",
    date_to: str = "",
) -> Dict[str, Any]:
    """Generate a structured diagnostic report from processed logs."""
    filtered = logs
    if date_from:
        filtered = [l for l in filtered if l.get("timestamp", "") >= date_from]
    if date_to:
        filtered = [l for l in filtered if l.get("timestamp", "") <= date_to + "T23:59:59Z"]

    total = len(filtered)
    sev_counts = Counter(l.get("severity", "INFO") for l in filtered)
    svc_errors = Counter(
        l.get("service", "unknown") for l in filtered if l.get("severity") in ("ERROR", "CRITICAL")
    )
    error_count = sev_counts.get("ERROR", 0) + sev_counts.get("CRITICAL", 0)
    error_rate = round((error_count / total) * 100, 2) if total else 0.0

    return {
        "report_id": f"RPT-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}",
        "report_type": report_type,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "date_from": date_from or "All",
        "date_to": date_to or "All",
        "summary": {
            "total_logs": total,
            "info_count": sev_counts.get("INFO", 0),
            "warning_count": sev_counts.get("WARNING", 0),
            "error_count": sev_counts.get("ERROR", 0),
            "critical_count": sev_counts.get("CRITICAL", 0),
            "error_rate_percent": error_rate,
            "most_affected_service": svc_errors.most_common(1)[0][0] if svc_errors else "None",
            "total_anomalies": len(anomalies),
            "total_incidents": len(incidents),
        },
        "affected_services": [{"service": k, "error_count": v} for k, v in svc_errors.most_common(10)],
        "top_recurring_errors": signatures[:10],
        "anomalies": anomalies[:10],
        "incidents": incidents[:10],
    }


def report_to_csv(report: Dict[str, Any]) -> str:
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["LogSight Diagnostic Report", report["report_id"]])
    writer.writerow(["Report Type", report["report_type"]])
    writer.writerow(["Generated At", report["generated_at"]])
    writer.writerow(["Date Range", f"{report['date_from']} to {report['date_to']}"])
    writer.writerow([])
    writer.writerow(["Metric", "Value"])
    for k, v in report["summary"].items():
        writer.writerow([k, v])
    writer.writerow([])
    writer.writerow(["Top Recurring Errors"])
    writer.writerow(["Signature ID", "Service", "Severity", "Occurrences", "Recurrence %", "Last Seen"])
    for s in report.get("top_recurring_errors", []):
        writer.writerow([s["signature_id"], s["service"], s["severity"], s["occurrence_count"], s["recurrence_percent"], s["last_seen"]])
    writer.writerow([])
    writer.writerow(["Root Cause Incidents (Rule-Based Suspected Causes)"])
    writer.writerow(["Incident ID", "Title", "Service", "Severity", "Occurrences", "Suspected Root Cause", "Status"])
    for inc in report.get("incidents", []):
        writer.writerow([inc["incident_id"], inc["title"], inc["service"], inc["severity"], inc["occurrence_count"], inc["suspected_root_cause"], inc["status"]])
    return output.getvalue()


def _pdf_escape(text: str) -> str:
    return str(text).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def report_to_pdf_bytes(report: Dict[str, Any]) -> bytes:
    """Create a valid PDF document without external binary dependencies."""
    lines = [
        f"LogSight Diagnostic Report - {report['report_id']}",
        f"Type: {report['report_type'].upper()} | Generated: {report['generated_at']}",
        f"Date Range: {report['date_from']} to {report['date_to']}",
        "-" * 72,
        "SUMMARY METRICS",
        f"Total Logs: {report['summary']['total_logs']} | Error Rate: {report['summary']['error_rate_percent']}%",
        f"INFO: {report['summary']['info_count']} | WARNING: {report['summary']['warning_count']} | ERROR: {report['summary']['error_count']} | CRITICAL: {report['summary']['critical_count']}",
        f"Most Affected Service: {report['summary']['most_affected_service']}",
        f"Detected Anomalies: {report['summary']['total_anomalies']} | Open Incidents: {report['summary']['total_incidents']}",
        "-" * 72,
        "TOP RECURRING ERRORS",
    ]
    for s in report.get("top_recurring_errors", [])[:6]:
        lines.append(f"- {s['signature_id']} ({s['service']}) | {s['occurrence_count']} hits | {s['severity']}")

    lines.append("-" * 72)
    lines.append("ROOT CAUSE INCIDENTS (RULE-BASED SUSPECTED CAUSES)")
    for inc in report.get("incidents", [])[:5]:
        lines.append(f"- [{inc['severity']}] {inc['incident_id']}: {inc['title']} ({inc['service']})")
        cause = inc["suspected_root_cause"][:88]
        lines.append(f"  {cause}")

    text_cmds = ["BT", "/F1 10 Tf", "40 760 Td", "14 TL"]
    for line in lines:
        text_cmds.append(f"({_pdf_escape(line[:92])}) Tj T*")
    text_cmds.append("ET")
    stream_data = "\n".join(text_cmds).encode("latin-1", errors="replace")

    objects = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n",
        f"4 0 obj << /Length {len(stream_data)} >> stream\n".encode("ascii") + stream_data + b"\nendstream endobj\n",
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
    ]

    pdf = bytearray(b"%PDF-1.4\n")
    offsets = []
    for obj in objects:
        offsets.append(len(pdf))
        pdf.extend(obj)
    xref_pos = len(pdf)
    pdf.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets:
        pdf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    pdf.extend(f"trailer << /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
    return bytes(pdf)

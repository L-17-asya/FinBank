from flask import Blueprint, Response, jsonify, request
from config.settings import settings
from services.anomaly_engine import detect_anomalies
from services.dynamodb_service import db_service
from services.pipeline import get_runtime_settings, get_system_state
from services.report_engine import generate_summary_report, report_to_csv, report_to_pdf_bytes
from services.s3_service import s3_service
from services.sns_service import sns_service

reports_bp = Blueprint("reports", __name__, url_prefix="/api")


@reports_bp.route("/reports", methods=["GET"])
def list_reports():
    return jsonify({"reports": db_service.get_reports()}), 200


@reports_bp.route("/reports/generate", methods=["POST"])
def create_report():
    body = request.get_json(silent=True) or {}
    report_type = body.get("report_type", "daily")
    date_from = body.get("date_from", "")
    date_to = body.get("date_to", "")

    logs = db_service.get_logs()
    signatures = db_service.get_signatures()
    incidents = db_service.get_incidents()
    runtime = get_runtime_settings()
    anomalies = detect_anomalies(logs, runtime["anomaly_thresholds"])

    report = generate_summary_report(
        logs=logs,
        signatures=signatures,
        anomalies=anomalies,
        incidents=incidents,
        report_type=report_type,
        date_from=date_from,
        date_to=date_to,
    )
    db_service.add_report(report)
    return jsonify({"report": report}), 201


@reports_bp.route("/reports/<report_id>/download", methods=["GET"])
def download_report(report_id: str):
    fmt = (request.args.get("format") or "pdf").lower()
    reports = db_service.get_reports()
    report = next((r for r in reports if r["report_id"] == report_id), None)
    if not report:
        return jsonify({"error": "Report not found"}), 404

    if fmt == "csv":
        return Response(
            report_to_csv(report),
            mimetype="text/csv",
            headers={"Content-Disposition": f"attachment; filename={report_id}.csv"},
        )
    pdf_bytes = report_to_pdf_bytes(report)
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={report_id}.pdf"},
    )


@reports_bp.route("/storage", methods=["GET"])
def get_storage():
    return jsonify(s3_service.get_usage()), 200


@reports_bp.route("/storage/lifecycle", methods=["PUT"])
def update_lifecycle():
    body = request.get_json(silent=True) or {}
    days = int(body.get("days", 30))
    res = s3_service.update_lifecycle_days(days)
    return jsonify({"message": f"Lifecycle expiration updated to {res['lifecycle_expiration_days']} days", **res}), 200


@reports_bp.route("/security", methods=["GET"])
def get_security():
    return jsonify({
        "mode": "simulation" if settings.SIMULATION_MODE else "aws_live",
        "aws_region": settings.AWS_REGION,
        "credentials_hardcoded": False,
        "iam_role_based_access": True,
        "pii_redaction_enabled": True,
        "schema_validation_enabled": True,
        "least_privilege_policies": [
            {"service": "Amazon S3", "actions": ["s3:PutObject", "s3:GetObject", "s3:ListBucket"], "scope": f"arn:aws:s3:::{settings.S3_BUCKET_NAME}/*"},
            {"service": "Amazon DynamoDB", "actions": ["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:Query", "dynamodb:UpdateItem"], "scope": f"arn:aws:dynamodb:{settings.AWS_REGION}:*:table/LogRecords|ErrorSignatures|Incidents|AlertHistory"},
            {"service": "Amazon SNS", "actions": ["sns:Publish", "sns:Subscribe"], "scope": settings.SNS_TOPIC_ARN or "arn:aws:sns:us-east-1:000000000000:logsight-alerts-sim"},
            {"service": "AWS IAM", "actions": ["EC2 Instance Profile"], "scope": "LogSightEC2Role (no static keys in code)"},
        ],
    }), 200


@reports_bp.route("/health", methods=["GET"])
def get_health():
    state = get_system_state()
    s3_usage = s3_service.get_usage()
    db_stats = db_service.get_table_stats()
    sns_status = sns_service.get_status()
    return jsonify({
        "status": "HEALTHY",
        "mode": "SIMULATION" if settings.SIMULATION_MODE else "AWS_LIVE",
        "version": settings.APP_VERSION,
        "services": {
            "backend_api": {"status": "GREEN", "label": "Operational"},
            "ec2_host": {"status": "GREEN", "label": "Local Dev / EC2 Ready" if settings.SIMULATION_MODE else "Running on EC2"},
            "s3": {"status": "YELLOW" if s3_usage["quota_warning"] else "GREEN", "label": f"{s3_usage['mode'].upper()} ({s3_usage['object_count']} objects)"},
            "dynamodb": {"status": "GREEN", "label": f"{db_stats['mode'].upper()} (4 tables)"},
            "sns": {"status": "GREEN", "label": f"{sns_status['mode'].upper()} ({sns_status['subscriptions_count']} subs)"},
        },
        "dynamodb_tables": db_stats["tables"],
        "metrics": state,
    }), 200

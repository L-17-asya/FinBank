from flask import Blueprint, jsonify, request
from services.pipeline import ingest_raw_logs
from services.sample_data_generator import generate_sample_logs, generate_demo_incident_logs
from services.dynamodb_service import db_service
from services.s3_service import s3_service

ingestion_bp = Blueprint("ingestion", __name__, url_prefix="/api/ingestion")


@ingestion_bp.route("", methods=["POST"])
def ingest_logs():
    body = request.get_json(silent=True)
    if body is None:
        return jsonify({"error": "Request body must be valid JSON"}), 400

    if isinstance(body, dict) and "logs" in body:
        records = body["logs"]
    elif isinstance(body, list):
        records = body
    elif isinstance(body, dict):
        records = [body]
    else:
        return jsonify({"error": "Provide a JSON object, array of logs, or {'logs': [...]}"}), 400

    if not isinstance(records, list):
        return jsonify({"error": "'logs' must be a JSON array"}), 400

    result = ingest_raw_logs(records, run_analysis=True)
    return jsonify(result), 200


@ingestion_bp.route("/sample", methods=["POST"])
def load_sample_logs():
    body = request.get_json(silent=True) or {}
    count = max(10, min(500, int(body.get("count", 120))))
    sample = generate_sample_logs(count=count)
    result = ingest_raw_logs(sample, run_analysis=True)
    return jsonify({"message": f"Generated and ingested {count} sample logs", **result}), 200


@ingestion_bp.route("/demo-incident", methods=["POST"])
def trigger_demo_incident():
    incident_logs = generate_demo_incident_logs(count=24)
    result = ingest_raw_logs(incident_logs, run_analysis=True)
    return jsonify({
        "message": "Demo Database Connection Failure incident generated and processed through the full pipeline",
        **result,
    }), 200


@ingestion_bp.route("/reset", methods=["POST"])
def reset_demo_data():
    db_service.reset_all()
    s3_service.clear_simulated_storage()
    return jsonify({"message": "All simulated logs, signatures, incidents, alerts, and reports have been cleared."}), 200

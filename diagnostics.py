from flask import Blueprint, jsonify, request
from services.dynamodb_service import db_service
from services.pipeline import run_diagnostics_pipeline

diagnostics_bp = Blueprint("diagnostics", __name__, url_prefix="/api/diagnostics")


@diagnostics_bp.route("", methods=["GET"])
def get_incidents():
    incidents = db_service.get_incidents()
    return jsonify({"incidents": incidents, "total": len(incidents)}), 200


@diagnostics_bp.route("/run", methods=["POST"])
def run_diagnostics():
    result = run_diagnostics_pipeline(emit_alerts=True)
    return jsonify({
        "message": "Root-cause diagnostics pipeline executed successfully",
        "signatures_count": len(result["signatures"]),
        "anomalies_count": len(result["anomalies"]),
        "incidents": result["incidents"],
        "alerts_created_count": len(result["alerts_created"]),
        "processing_ms": result["processing_ms"],
    }), 200


@diagnostics_bp.route("/<incident_id>", methods=["PATCH"])
def update_incident(incident_id: str):
    body = request.get_json(silent=True) or {}
    status = str(body.get("status", "")).upper()
    if status not in ("OPEN", "INVESTIGATING", "RESOLVED"):
        return jsonify({"error": "Status must be OPEN, INVESTIGATING, or RESOLVED"}), 400
    updated = db_service.update_incident_status(incident_id, status)
    if not updated:
        return jsonify({"error": "Incident not found"}), 404
    return jsonify({"incident": updated}), 200

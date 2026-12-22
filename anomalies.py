from flask import Blueprint, jsonify, request
from services.anomaly_engine import detect_anomalies
from services.dynamodb_service import db_service
from services.pipeline import get_runtime_settings, save_runtime_settings

anomalies_bp = Blueprint("anomalies", __name__, url_prefix="/api")


@anomalies_bp.route("/recurring", methods=["GET"])
def get_recurring():
    signatures = db_service.get_signatures()
    return jsonify({"signatures": signatures, "total": len(signatures)}), 200


@anomalies_bp.route("/anomalies", methods=["GET"])
def get_anomalies():
    logs = db_service.get_logs()
    runtime = get_runtime_settings()
    window = request.args.get("window_minutes")
    thresholds = dict(runtime["anomaly_thresholds"])
    if window:
        try:
            thresholds["window_minutes"] = int(window)
        except ValueError:
            pass
    anomalies = detect_anomalies(logs, thresholds)
    return jsonify({
        "anomalies": anomalies,
        "total": len(anomalies),
        "thresholds": thresholds,
    }), 200


@anomalies_bp.route("/settings", methods=["GET", "PUT"])
def manage_settings():
    if request.method == "PUT":
        payload = request.get_json(silent=True) or {}
        updated = save_runtime_settings(payload)
        return jsonify({"message": "Settings updated successfully", **updated}), 200
    return jsonify(get_runtime_settings()), 200

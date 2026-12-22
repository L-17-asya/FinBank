from flask import Blueprint, jsonify, request
from services.dynamodb_service import db_service
from services.sns_service import sns_service

alerts_bp = Blueprint("alerts", __name__, url_prefix="/api/alerts")


@alerts_bp.route("", methods=["GET"])
def list_alerts():
    return jsonify({
        "alerts": db_service.get_alerts(),
        "subscriptions": db_service.get_subscriptions(),
        "sns_status": sns_service.get_status(),
    }), 200


@alerts_bp.route("/test", methods=["POST"])
def send_test_alert():
    body = request.get_json(silent=True) or {}
    alert = sns_service.send_alert(
        title=body.get("title", "Test Critical Incident Alert"),
        service=body.get("service", "payment-service"),
        severity=body.get("severity", "CRITICAL"),
        alert_type="MANUAL_TEST",
        message=body.get("message", "Manual verification alert triggered from LogSight Alerts console."),
        occurrences=int(body.get("occurrences", 1)),
        time_window="Manual",
    )
    return jsonify({"alert": alert}), 201


@alerts_bp.route("/subscriptions", methods=["POST"])
def add_subscription():
    body = request.get_json(silent=True) or {}
    email = (body.get("email") or "").strip()
    if not email or "@" not in email:
        return jsonify({"error": "Please provide a valid email address"}), 400
    sub = sns_service.subscribe_email(email)
    return jsonify({"subscription": sub}), 201


@alerts_bp.route("/subscriptions/<path:email>", methods=["DELETE"])
def delete_subscription(email: str):
    db_service.remove_subscription(email)
    return jsonify({"message": f"Removed subscription for {email}"}), 200

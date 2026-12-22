from collections import Counter
from flask import Blueprint, jsonify
from services.classification_engine import classification_engine
from services.dynamodb_service import db_service

classification_bp = Blueprint("classification", __name__, url_prefix="/api/classification")


@classification_bp.route("", methods=["GET"])
def get_classification():
    logs = db_service.get_logs()
    by_taxonomy = Counter(l.get("error_taxonomy", "UNKNOWN_ERROR") for l in logs)
    by_severity = Counter(l.get("severity", "INFO") for l in logs)
    by_service = Counter(l.get("service_category", "Unknown") for l in logs)

    return jsonify({
        "by_taxonomy": [{"name": k, "count": v} for k, v in by_taxonomy.most_common()],
        "by_severity": [{"name": k, "count": v} for k, v in by_severity.most_common()],
        "by_service": [{"name": k, "count": v} for k, v in by_service.most_common()],
        "rules": classification_engine.rules,
        "sample_classified": logs[:30],
    }), 200

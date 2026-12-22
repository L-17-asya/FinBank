from flask import Flask, jsonify
from flask_cors import CORS

from config.settings import settings
from routes.alerts import alerts_bp
from routes.auth import auth_bp
from routes.anomalies import anomalies_bp
from routes.classification import classification_bp
from routes.diagnostics import diagnostics_bp
from routes.ingestion import ingestion_bp
from routes.logs import logs_bp
from routes.reports import reports_bp
from routes.services import services_bp
from services.dynamodb_service import db_service
from services.pipeline import ingest_raw_logs
from services.sample_data_generator import generate_sample_logs


def create_app() -> Flask:
    app = Flask(__name__)
    CORS(app, resources={r"/api/*": {"origins": "*"}})

    app.register_blueprint(ingestion_bp)
    app.register_blueprint(logs_bp)
    app.register_blueprint(services_bp)
    app.register_blueprint(classification_bp)
    app.register_blueprint(anomalies_bp)
    app.register_blueprint(diagnostics_bp)
    app.register_blueprint(alerts_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(reports_bp)

    @app.route("/")
    def root():
        return jsonify({
            "app": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "mode": "SIMULATION" if settings.SIMULATION_MODE else "AWS_LIVE",
            "status": "running",
        })

    # Seed realistic initial demo data on first run so the dashboard is immediately alive
    if not db_service.get_logs():
        sample = generate_sample_logs(count=120)
        ingest_raw_logs(sample, run_analysis=True)

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host=settings.FLASK_HOST, port=settings.FLASK_PORT, debug=settings.FLASK_DEBUG)

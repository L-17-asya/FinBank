import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
ROOT_DIR = BASE_DIR.parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

load_dotenv(ROOT_DIR / ".env")


class Settings:
    """Application configuration loaded from environment variables."""

    APP_NAME = "LogSight"
    APP_VERSION = "1.0.0"

    FLASK_HOST = os.getenv("FLASK_HOST", "0.0.0.0")
    FLASK_PORT = int(os.getenv("FLASK_PORT", "5000"))
    FLASK_DEBUG = os.getenv("FLASK_DEBUG", "true").lower() == "true"
    CORS_ORIGINS = [
        origin.strip()
        for origin in os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",")
        if origin.strip()
    ]

    AWS_REGION = os.getenv("AWS_REGION", "us-east-1")
    S3_BUCKET_NAME = os.getenv("S3_BUCKET_NAME", "logsight-structured-logs-dev")
    S3_STORAGE_LIMIT_GB = float(os.getenv("S3_STORAGE_LIMIT_GB", "5.0"))
    S3_STORAGE_LIMIT_BYTES = int(S3_STORAGE_LIMIT_GB * 1024 * 1024 * 1024)

    DYNAMODB_LOGS_TABLE = os.getenv("DYNAMODB_LOGS_TABLE", "LogRecords")
    DYNAMODB_SIGNATURES_TABLE = os.getenv("DYNAMODB_SIGNATURES_TABLE", "ErrorSignatures")
    DYNAMODB_INCIDENTS_TABLE = os.getenv("DYNAMODB_INCIDENTS_TABLE", "Incidents")
    DYNAMODB_ALERTS_TABLE = os.getenv("DYNAMODB_ALERTS_TABLE", "AlertHistory")

    SNS_TOPIC_ARN = os.getenv("SNS_TOPIC_ARN", "")

    _env_sim = os.getenv("SIMULATION_MODE", "true").lower() == "true"
    _has_aws_creds = bool(os.getenv("AWS_ACCESS_KEY_ID") or os.getenv("AWS_PROFILE") or os.getenv("AWS_ROLE_ARN"))
    SIMULATION_MODE = _env_sim or not _has_aws_creds

    DATA_DIR = DATA_DIR
    S3_SIM_DIR = DATA_DIR / "s3_bucket"
    DB_SIM_FILE = DATA_DIR / "dynamodb_store.json"
    SETTINGS_FILE = DATA_DIR / "runtime_settings.json"
    SYSTEM_STATE_FILE = DATA_DIR / "system_state.json"

    DEFAULT_ANOMALY_THRESHOLDS = {
        "window_minutes": 5,
        "error_count_threshold": 20,
        "critical_count_threshold": 5,
        "error_rate_spike_percent": 35.0,
        "auth_failure_threshold": 8,
        "db_failure_threshold": 6,
        "payment_failure_threshold": 5,
    }


settings = Settings()
settings.S3_SIM_DIR.mkdir(parents=True, exist_ok=True)

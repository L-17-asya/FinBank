import hashlib
import json
import secrets
import uuid
from datetime import datetime, timezone
from flask import Blueprint, jsonify, request
from config.settings import settings
from services.pipeline import ingest_raw_logs

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")
USERS_FILE = settings.DATA_DIR / "users.json"


def _hash_pw(pw: str) -> str:
    return hashlib.sha256(pw.encode("utf-8")).hexdigest()


def _load_users():
    defaults = {
        "user@finbank.com": {
            "password_hash": _hash_pw("user123"),
            "role": "USER",
            "name": "Aarav Sharma",
            "account_number": "FB-4029-8831",
            "balance": 124500.00,
        },
        "admin@finbank.com": {
            "password_hash": _hash_pw("admin123"),
            "role": "ADMIN",
            "name": "Priya Nair (SOC Admin)",
            "account_number": "ADMIN-001",
            "balance": 0.0,
        },
    }
    if USERS_FILE.exists():
        try:
            saved = json.loads(USERS_FILE.read_text(encoding="utf-8"))
            defaults.update(saved)
        except Exception:
            pass
    return defaults


def _save_user(email: str, record: dict):
    saved = {}
    if USERS_FILE.exists():
        try:
            saved = json.loads(USERS_FILE.read_text(encoding="utf-8"))
        except Exception:
            saved = {}
    saved[email] = record
    USERS_FILE.write_text(json.dumps(saved, indent=2), encoding="utf-8")


ACTIVE_TOKENS = {}


@auth_bp.route("/signup", methods=["POST"])
def signup():
    body = request.get_json(silent=True) or {}
    name = (body.get("name") or "").strip()
    email = (body.get("email") or "").strip().lower()
    password = body.get("password") or ""

    if not name or not email or "@" not in email or len(password) < 4:
        return jsonify({"error": "Provide a full name, valid email, and password (min 4 characters)."}), 400

    users = _load_users()
    if email in users:
        return jsonify({"error": "An account with this email already exists. Please sign in."}), 409

    account_number = f"FB-{secrets.randbelow(9000) + 1000}-{secrets.randbelow(9000) + 1000}"
    record = {
        "password_hash": _hash_pw(password),
        "role": "USER",
        "name": name,
        "account_number": account_number,
        "balance": 50000.00,
    }
    _save_user(email, record)

    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    ingest_raw_logs([{
        "timestamp": now_iso,
        "log_id": f"SIGNUP-{uuid.uuid4().hex[:6].upper()}",
        "service": "user-service",
        "environment": "production",
        "severity": "INFO",
        "error_code": "NONE",
        "message": f"New FinBank customer account created: {email} ({account_number})",
        "trace_id": f"TRACE-REG-{uuid.uuid4().hex[:6].upper()}",
        "host": "ec2-finbank-01",
        "metadata": {"endpoint": "/api/auth/signup", "status_code": 201, "user": email},
    }], run_analysis=False)

    return jsonify({"message": "Account created successfully! You can now sign in.", "email": email, "account_number": account_number}), 201


@auth_bp.route("/login", methods=["POST"])
def login():
    body = request.get_json(silent=True) or {}
    email = (body.get("email") or "").strip().lower()
    password = body.get("password") or ""
    expected_role = (body.get("role") or "").strip().upper()

    user = _load_users().get(email)
    if not user or user["password_hash"] != _hash_pw(password):
        # Emit real failed authentication log into LogSight pipeline
        now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        ingest_raw_logs([{
            "timestamp": now_iso,
            "log_id": f"AUTH-{uuid.uuid4().hex[:6].upper()}",
            "service": "authentication-service",
            "environment": "production",
            "severity": "ERROR",
            "error_code": "AUTH_401",
            "message": f"Banking login failed for {email or 'unknown'} ({expected_role or 'PORTAL'})",
            "trace_id": f"TRACE-AUTH-{uuid.uuid4().hex[:6].upper()}",
            "host": "ec2-finbank-01",
            "metadata": {"endpoint": "/api/auth/login", "status_code": 401, "portal": expected_role or "UNKNOWN"},
        }], run_analysis=True)
        return jsonify({"error": "Invalid email or password"}), 401

    if expected_role and user["role"] != expected_role:
        return jsonify({"error": f"This account is not authorized for the {expected_role.title()} Portal."}), 403

    token = secrets.token_hex(24)
    session = {
        "token": token,
        "email": email,
        "role": user["role"],
        "name": user["name"],
        "account_number": user["account_number"],
        "balance": user["balance"],
    }
    ACTIVE_TOKENS[token] = session

    # Emit successful login audit log
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    ingest_raw_logs([{
        "timestamp": now_iso,
        "log_id": f"AUTH-{uuid.uuid4().hex[:6].upper()}",
        "service": "authentication-service",
        "environment": "production",
        "severity": "INFO",
        "error_code": "NONE",
        "message": f"Successful {user['role']} portal login: {email}",
        "trace_id": f"TRACE-AUTH-{uuid.uuid4().hex[:6].upper()}",
        "host": "ec2-finbank-01",
        "metadata": {"endpoint": "/api/auth/login", "status_code": 200, "role": user["role"]},
    }], run_analysis=False)

    return jsonify({"session": session}), 200


@auth_bp.route("/logout", methods=["POST"])
def logout():
    body = request.get_json(silent=True) or {}
    token = body.get("token")
    if token in ACTIVE_TOKENS:
        del ACTIVE_TOKENS[token]
    return jsonify({"message": "Logged out successfully"}), 200


@auth_bp.route("/banking-event", methods=["POST"])
def emit_banking_event():
    """Accept a banking action from the User Portal and ingest it into LogSight."""
    body = request.get_json(silent=True) or {}
    event_type = (body.get("event_type") or "TRANSFER").upper()
    amount = float(body.get("amount") or 0)
    recipient = body.get("recipient") or "External Account"
    simulate_failure = bool(body.get("simulate_failure", False))
    user_email = body.get("email") or "user@finbank.com"
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    log_id = f"BNK-{uuid.uuid4().hex[:6].upper()}"

    if simulate_failure:
        if event_type == "TRANSFER":
            log = {
                "timestamp": now_iso, "log_id": log_id, "service": "payment-service",
                "environment": "production", "severity": "CRITICAL", "error_code": "PAY_500",
                "message": f"Payment processing failure: NEFT/IMPS transfer of INR {amount:.2f} to {recipient} timed out",
                "trace_id": f"TRACE-BNK-{uuid.uuid4().hex[:6].upper()}", "host": "ec2-finbank-01",
                "metadata": {"endpoint": "/api/banking/transfer", "status_code": 500, "user": user_email, "amount": amount},
            }
        elif event_type == "CARD":
            log = {
                "timestamp": now_iso, "log_id": log_id, "service": "payment-service",
                "environment": "production", "severity": "ERROR", "error_code": "PAY_DECLINED",
                "message": f"Card transaction declined by payment gateway for INR {amount:.2f}",
                "trace_id": f"TRACE-BNK-{uuid.uuid4().hex[:6].upper()}", "host": "ec2-finbank-01",
                "metadata": {"endpoint": "/api/banking/card", "status_code": 402, "user": user_email, "amount": amount},
            }
        elif event_type == "DB_CHECK":
            log = {
                "timestamp": now_iso, "log_id": log_id, "service": "database-service",
                "environment": "production", "severity": "CRITICAL", "error_code": "DB_TIMEOUT",
                "message": "Database connection timeout while fetching account ledger balance",
                "trace_id": f"TRACE-BNK-{uuid.uuid4().hex[:6].upper()}", "host": "ec2-finbank-01",
                "metadata": {"endpoint": "/db/ledger", "status_code": 504, "user": user_email},
            }
        else:
            log = {
                "timestamp": now_iso, "log_id": log_id, "service": "order-service",
                "environment": "production", "severity": "ERROR", "error_code": "API_500",
                "message": f"Banking service error during {event_type} request",
                "trace_id": f"TRACE-BNK-{uuid.uuid4().hex[:6].upper()}", "host": "ec2-finbank-01",
                "metadata": {"endpoint": f"/api/banking/{event_type.lower()}", "status_code": 500, "user": user_email},
            }
    else:
        log = {
            "timestamp": now_iso, "log_id": log_id,
            "service": "payment-service" if event_type in ("TRANSFER", "BILL", "CARD") else "user-service",
            "environment": "production", "severity": "INFO", "error_code": "NONE",
            "message": f"Banking {event_type.title()} succeeded: INR {amount:.2f} ({recipient})" if amount > 0 else f"Banking {event_type.title()} completed successfully",
            "trace_id": f"TRACE-BNK-{uuid.uuid4().hex[:6].upper()}", "host": "ec2-finbank-01",
            "metadata": {"endpoint": f"/api/banking/{event_type.lower()}", "status_code": 200, "user": user_email, "amount": amount},
        }

    result = ingest_raw_logs([log], run_analysis=True)
    return jsonify({"log": log, "pipeline_result": result}), 201

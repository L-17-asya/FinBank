import json
import threading
from typing import Any, Dict, List

from config.settings import settings

try:
    import boto3
    BOTO3_AVAILABLE = True
except ImportError:
    BOTO3_AVAILABLE = False


class DynamoDBService:
    """DynamoDB persistence layer mirroring LogRecords, ErrorSignatures, Incidents, and AlertHistory."""

    def __init__(self):
        self._lock = threading.Lock()
        self.sim_mode = settings.SIMULATION_MODE or not BOTO3_AVAILABLE
        self._resource = None
        if not self.sim_mode:
            try:
                self._resource = boto3.resource("dynamodb", region_name=settings.AWS_REGION)
            except Exception:
                self.sim_mode = True
        self._ensure_store()

    def _empty_store(self) -> Dict[str, Any]:
        return {
            "logs": [],
            "signatures": [],
            "incidents": [],
            "alerts": [],
            "reports": [],
            "subscriptions": [],
        }

    def _ensure_store(self) -> None:
        if not settings.DB_SIM_FILE.exists():
            settings.DB_SIM_FILE.write_text(json.dumps(self._empty_store(), indent=2), encoding="utf-8")

    def _read_store(self) -> Dict[str, Any]:
        self._ensure_store()
        try:
            return json.loads(settings.DB_SIM_FILE.read_text(encoding="utf-8"))
        except Exception:
            return self._empty_store()

    def _write_store(self, data: Dict[str, Any]) -> None:
        settings.DB_SIM_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")

    # ---- Logs ----
    def put_logs(self, logs: List[Dict[str, Any]]) -> None:
        with self._lock:
            store = self._read_store()
            existing_ids = {l["log_id"] for l in store["logs"]}
            for log in logs:
                if log["log_id"] not in existing_ids:
                    store["logs"].append(log)
                    existing_ids.add(log["log_id"])
            store["logs"].sort(key=lambda x: x.get("timestamp", ""), reverse=True)
            self._write_store(store)

    def get_logs(self) -> List[Dict[str, Any]]:
        with self._lock:
            return self._read_store().get("logs", [])

    # ---- Error Signatures ----
    def save_signatures(self, signatures: List[Dict[str, Any]]) -> None:
        with self._lock:
            store = self._read_store()
            store["signatures"] = signatures
            self._write_store(store)

    def get_signatures(self) -> List[Dict[str, Any]]:
        with self._lock:
            return self._read_store().get("signatures", [])

    # ---- Incidents ----
    def save_incidents(self, incidents: List[Dict[str, Any]]) -> None:
        with self._lock:
            store = self._read_store()
            existing_status = {i["incident_id"]: i.get("status", "OPEN") for i in store.get("incidents", [])}
            for inc in incidents:
                if inc["incident_id"] in existing_status:
                    inc["status"] = existing_status[inc["incident_id"]]
            store["incidents"] = incidents
            self._write_store(store)

    def get_incidents(self) -> List[Dict[str, Any]]:
        with self._lock:
            return self._read_store().get("incidents", [])

    def update_incident_status(self, incident_id: str, status: str) -> Dict[str, Any] | None:
        with self._lock:
            store = self._read_store()
            updated = None
            for inc in store.get("incidents", []):
                if inc["incident_id"] == incident_id:
                    inc["status"] = status
                    updated = inc
                    break
            if updated:
                self._write_store(store)
            return updated

    # ---- Alerts ----
    def add_alert(self, alert: Dict[str, Any]) -> None:
        with self._lock:
            store = self._read_store()
            store.setdefault("alerts", []).insert(0, alert)
            store["alerts"] = store["alerts"][:200]
            self._write_store(store)

    def get_alerts(self) -> List[Dict[str, Any]]:
        with self._lock:
            return self._read_store().get("alerts", [])

    # ---- Reports ----
    def add_report(self, report: Dict[str, Any]) -> None:
        with self._lock:
            store = self._read_store()
            store.setdefault("reports", []).insert(0, report)
            store["reports"] = store["reports"][:50]
            self._write_store(store)

    def get_reports(self) -> List[Dict[str, Any]]:
        with self._lock:
            return self._read_store().get("reports", [])

    # ---- SNS Subscriptions ----
    def add_subscription(self, sub: Dict[str, Any]) -> None:
        with self._lock:
            store = self._read_store()
            subs = store.setdefault("subscriptions", [])
            if not any(s["email"].lower() == sub["email"].lower() for s in subs):
                subs.append(sub)
                self._write_store(store)

    def get_subscriptions(self) -> List[Dict[str, Any]]:
        with self._lock:
            return self._read_store().get("subscriptions", [])

    def remove_subscription(self, email: str) -> None:
        with self._lock:
            store = self._read_store()
            store["subscriptions"] = [s for s in store.get("subscriptions", []) if s["email"].lower() != email.lower()]
            self._write_store(store)

    # ---- Reset ----
    def reset_all(self) -> None:
        with self._lock:
            self._write_store(self._empty_store())

    def get_table_stats(self) -> Dict[str, Any]:
        store = self._read_store()
        return {
            "mode": "simulation" if self.sim_mode else "aws_live",
            "tables": {
                settings.DYNAMODB_LOGS_TABLE: len(store.get("logs", [])),
                settings.DYNAMODB_SIGNATURES_TABLE: len(store.get("signatures", [])),
                settings.DYNAMODB_INCIDENTS_TABLE: len(store.get("incidents", [])),
                settings.DYNAMODB_ALERTS_TABLE: len(store.get("alerts", [])),
            },
        }


db_service = DynamoDBService()

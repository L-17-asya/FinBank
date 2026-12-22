import uuid
from datetime import datetime, timezone
from typing import Any, Dict

from config.settings import settings
from services.dynamodb_service import db_service

try:
    import boto3
    BOTO3_AVAILABLE = True
except ImportError:
    BOTO3_AVAILABLE = False


class SNSAlertService:
    """Amazon SNS notification integration with local simulation mode."""

    def __init__(self):
        self.topic_arn = settings.SNS_TOPIC_ARN
        self.sim_mode = settings.SIMULATION_MODE or not BOTO3_AVAILABLE or not self.topic_arn
        self._client = None
        if not self.sim_mode:
            try:
                self._client = boto3.client("sns", region_name=settings.AWS_REGION)
            except Exception:
                self.sim_mode = True

    def send_alert(
        self,
        title: str,
        service: str,
        severity: str,
        alert_type: str,
        message: str,
        incident_id: str = "",
        occurrences: int = 1,
        time_window: str = "5 minutes",
    ) -> Dict[str, Any]:
        alert_id = f"ALT-{uuid.uuid4().hex[:8].upper()}"
        now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        delivery_status = "SIMULATED"

        if not self.sim_mode and self._client:
            try:
                self._client.publish(
                    TopicArn=self.topic_arn,
                    Subject=f"[LogSight {severity}] {title}"[:100],
                    Message=f"{title}\nService: {service}\nSeverity: {severity}\nOccurrences: {occurrences}\nWindow: {time_window}\nDetails: {message}",
                )
                delivery_status = "DELIVERED"
            except Exception:
                delivery_status = "FAILED"

        alert = {
            "alert_id": alert_id,
            "incident_id": incident_id,
            "title": title,
            "service": service,
            "severity": severity,
            "alert_type": alert_type,
            "message": message,
            "occurrences": occurrences,
            "time_window": time_window,
            "notification_status": delivery_status,
            "topic_arn": self.topic_arn or "arn:aws:sns:us-east-1:000000000000:logsight-alerts-sim",
            "status": "Triggered",
            "timestamp": now_iso,
        }
        db_service.add_alert(alert)
        return alert

    def subscribe_email(self, email: str) -> Dict[str, Any]:
        sub_status = "SIMULATED_CONFIRMED"
        if not self.sim_mode and self._client:
            try:
                self._client.subscribe(TopicArn=self.topic_arn, Protocol="email", Endpoint=email)
                sub_status = "PENDING_CONFIRMATION"
            except Exception:
                sub_status = "FAILED"
        sub = {
            "email": email,
            "status": sub_status,
            "subscribed_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        db_service.add_subscription(sub)
        return sub

    def get_status(self) -> Dict[str, Any]:
        return {
            "mode": "simulation" if self.sim_mode else "aws_live",
            "topic_arn": self.topic_arn or "arn:aws:sns:us-east-1:000000000000:logsight-alerts-sim",
            "subscriptions_count": len(db_service.get_subscriptions()),
        }


sns_service = SNSAlertService()

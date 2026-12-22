import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from config.settings import settings

try:
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError
    BOTO3_AVAILABLE = True
except ImportError:
    BOTO3_AVAILABLE = False


class S3StorageService:
    """S3 integration with application-level <5 GB quota check and local simulation fallback."""

    def __init__(self):
        self.bucket = settings.S3_BUCKET_NAME
        self.limit_bytes = settings.S3_STORAGE_LIMIT_BYTES
        self.sim_mode = settings.SIMULATION_MODE or not BOTO3_AVAILABLE
        self.lifecycle_days = 30
        self._client = None
        if not self.sim_mode:
            try:
                self._client = boto3.client("s3", region_name=settings.AWS_REGION)
            except Exception:
                self.sim_mode = True

    def _build_key(self, log: Dict[str, Any]) -> str:
        ts = log.get("timestamp", datetime.now(timezone.utc).isoformat())
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except Exception:
            dt = datetime.now(timezone.utc)
        service = log.get("service", "unknown")
        return f"{dt.year:04d}/{dt.month:02d}/{dt.day:02d}/{service}/{log['log_id']}.json"

    def get_usage(self) -> Dict[str, Any]:
        total_bytes = 0
        object_count = 0
        recent_objects: List[Dict[str, Any]] = []

        if self.sim_mode:
            files = sorted(
                settings.S3_SIM_DIR.rglob("*.json"),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
            object_count = len(files)
            for f in files:
                size = f.stat().st_size
                total_bytes += size
                if len(recent_objects) < 15:
                    rel = f.relative_to(settings.S3_SIM_DIR).as_posix()
                    recent_objects.append({
                        "key": rel,
                        "size_bytes": size,
                        "last_modified": datetime.fromtimestamp(f.stat().st_mtime, timezone.utc).isoformat().replace("+00:00", "Z"),
                    })
        else:
            try:
                paginator = self._client.get_paginator("list_objects_v2")
                for page in paginator.paginate(Bucket=self.bucket):
                    for obj in page.get("Contents", []):
                        object_count += 1
                        total_bytes += obj.get("Size", 0)
                        if len(recent_objects) < 15:
                            recent_objects.append({
                                "key": obj["Key"],
                                "size_bytes": obj["Size"],
                                "last_modified": obj["LastModified"].astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
                            })
            except Exception:
                return self._fallback_status()

        used_mb = round(total_bytes / (1024 * 1024), 4)
        used_gb = round(total_bytes / (1024 * 1024 * 1024), 6)
        percent = round((total_bytes / self.limit_bytes) * 100, 4) if self.limit_bytes else 0.0
        warning = percent >= 80.0
        blocked = total_bytes >= self.limit_bytes

        return {
            "bucket": self.bucket,
            "mode": "simulation" if self.sim_mode else "aws_live",
            "object_count": object_count,
            "used_bytes": total_bytes,
            "used_mb": used_mb,
            "used_gb": used_gb,
            "limit_gb": settings.S3_STORAGE_LIMIT_GB,
            "usage_percent": percent,
            "quota_warning": warning,
            "quota_exceeded": blocked,
            "lifecycle_expiration_days": self.lifecycle_days,
            "recent_objects": recent_objects,
        }

    def _fallback_status(self) -> Dict[str, Any]:
        return {
            "bucket": self.bucket,
            "mode": "aws_error",
            "object_count": 0,
            "used_bytes": 0,
            "used_mb": 0.0,
            "used_gb": 0.0,
            "limit_gb": settings.S3_STORAGE_LIMIT_GB,
            "usage_percent": 0.0,
            "quota_warning": False,
            "quota_exceeded": False,
            "lifecycle_expiration_days": self.lifecycle_days,
            "recent_objects": [],
        }

    def store_logs(self, logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Store structured JSON logs with application-level storage quota enforcement."""
        usage = self.get_usage()
        if usage["quota_exceeded"]:
            return {
                "stored": 0,
                "blocked": len(logs),
                "reason": f"Application-level storage quota exceeded ({settings.S3_STORAGE_LIMIT_GB} GB limit).",
            }

        stored = 0
        running_bytes = usage["used_bytes"]
        for log in logs:
            payload = json.dumps(log, indent=2).encode("utf-8")
            if running_bytes + len(payload) > self.limit_bytes:
                return {
                    "stored": stored,
                    "blocked": len(logs) - stored,
                    "reason": "Reached application-level 5 GB storage budget.",
                }
            key = self._build_key(log)
            if self.sim_mode:
                dest = settings.S3_SIM_DIR / key
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(payload)
            else:
                try:
                    self._client.put_object(
                        Bucket=self.bucket,
                        Key=key,
                        Body=payload,
                        ContentType="application/json",
                    )
                except (BotoCoreError, ClientError):
                    return {"stored": stored, "blocked": len(logs) - stored, "reason": "S3 upload failed."}
            running_bytes += len(payload)
            stored += 1

        return {"stored": stored, "blocked": 0, "reason": None}

    def update_lifecycle_days(self, days: int) -> Dict[str, Any]:
        self.lifecycle_days = max(1, min(365, int(days)))
        return {"lifecycle_expiration_days": self.lifecycle_days, "mode": "simulation" if self.sim_mode else "aws_live"}

    def clear_simulated_storage(self) -> None:
        if settings.S3_SIM_DIR.exists():
            for p in sorted(settings.S3_SIM_DIR.rglob("*"), reverse=True):
                if p.is_file():
                    p.unlink()
                elif p.is_dir():
                    try:
                        p.rmdir()
                    except OSError:
                        pass


s3_service = S3StorageService()

"""Cloud Logging evidence collection tools for GCP audits."""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

try:
    from google.auth.exceptions import DefaultCredentialsError
except ImportError:  # pragma: no cover - exercised only when dependencies are absent.
    class DefaultCredentialsError(Exception):
        """Fallback credentials error used when google-auth is unavailable."""

try:
    from google.cloud import logging_v2
except ImportError:  # pragma: no cover - exercised only when dependencies are absent.
    logging_v2 = None  # type: ignore[assignment]

from schemas.tool_schemas import LogEntry, SuspiciousEvent
from utils.logging_utils import get_logger, log_timing

logger = get_logger(__name__)

SECURITY_METHOD_PATTERNS = (
    "SetIamPolicy",
    "Delete",
    "CreateServiceAccountKey",
    "UpdateServiceAccount",
    "SetOrgPolicy",
    "UpdateAccessPolicy",
    "Insert",
)


def list_logging_sinks(project_id: str) -> dict[str, Any]:
    """Return a placeholder logging sink response for the requested project."""
    return {
        "project_id": project_id,
        "resource_type": "logging_sink",
        "status": "pending_implementation",
        "items": [],
    }


def _normalize_log_entry(entry: Any) -> LogEntry:
    """Normalize a Cloud Logging entry into the project LogEntry schema."""
    payload = entry.payload if isinstance(entry.payload, dict) else {}
    proto_payload = payload.get("protoPayload", payload)
    authentication_info = proto_payload.get("authenticationInfo", {})
    resource_name = proto_payload.get("resourceName") or payload.get("resourceName")
    method_name = proto_payload.get("methodName") or payload.get("methodName")
    message = payload.get("message") or method_name or ""

    return LogEntry(
        log_name=getattr(entry, "log_name", ""),
        timestamp=getattr(entry, "timestamp", None),
        severity=str(getattr(entry, "severity", "DEFAULT")),
        principal_email=authentication_info.get("principalEmail"),
        method_name=method_name,
        resource_name=resource_name,
        message=str(message),
        payload=payload,
    )


@log_timing
def get_audit_logs(project_id: str, hours: int = 24) -> list[dict[str, Any]]:
    """Fetch recent security-relevant audit logs for a GCP project."""
    logger.info("Fetching last %s hours of audit logs for project %s", hours, project_id)
    try:
        if logging_v2 is None:
            logger.warning("google-cloud-logging is not installed; returning mock audit log list.")
            return []

        start_time = datetime.now(UTC) - timedelta(hours=hours)
        method_filters = " OR ".join(f'protoPayload.methodName:"{pattern}"' for pattern in SECURITY_METHOD_PATTERNS)
        log_filter = (
            f'timestamp >= "{start_time.isoformat()}" '
            f'AND logName:"cloudaudit.googleapis.com" '
            f"AND ({method_filters})"
        )
        client = logging_v2.Client(project=project_id)
        entries = client.list_entries(filter_=log_filter, order_by=logging_v2.DESCENDING)
        normalized_entries = [_normalize_log_entry(entry).model_dump(mode="json") for entry in entries]
        logger.info("Fetched %s security-relevant audit logs for project %s", len(normalized_entries), project_id)
        return normalized_entries
    except DefaultCredentialsError:
        logger.exception("GCP credentials are unavailable for audit log collection.")
        return []
    except Exception:  # noqa: BLE001 - tools must catch and log all GCP client failures.
        logger.exception("Failed to fetch audit logs for project %s", project_id)
        return []


@log_timing
def find_suspicious_activity(logs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Analyze audit logs for after-hours access, bulk deletions, and permission changes."""
    logger.info("Analyzing %s audit logs for suspicious activity", len(logs))
    try:
        suspicious_events: list[SuspiciousEvent] = []
        deletion_events_by_principal: dict[str, list[dict[str, Any]]] = defaultdict(list)

        for log in logs:
            timestamp_value = log.get("timestamp")
            timestamp = datetime.fromisoformat(timestamp_value) if isinstance(timestamp_value, str) else timestamp_value
            method_name = str(log.get("method_name") or "")
            principal_email = log.get("principal_email")

            if isinstance(timestamp, datetime) and timestamp.hour in {0, 1, 2, 3, 4, 5, 22, 23}:
                suspicious_events.append(
                    SuspiciousEvent(
                        event_type="after_hours_access",
                        severity="Medium",
                        description="Security-relevant activity occurred outside normal business hours.",
                        principal_email=principal_email,
                        resource_name=log.get("resource_name"),
                        timestamp=timestamp,
                        evidence=log,
                    )
                )

            if "delete" in method_name.lower():
                deletion_events_by_principal[str(principal_email or "unknown")].append(log)

            if "setiampolicy" in method_name.lower() or "permission" in method_name.lower():
                suspicious_events.append(
                    SuspiciousEvent(
                        event_type="permission_change",
                        severity="High",
                        description="IAM permissions or access policies were changed.",
                        principal_email=principal_email,
                        resource_name=log.get("resource_name"),
                        timestamp=timestamp if isinstance(timestamp, datetime) else None,
                        evidence=log,
                    )
                )

        for principal_email, deletion_events in deletion_events_by_principal.items():
            if len(deletion_events) >= 10:
                suspicious_events.append(
                    SuspiciousEvent(
                        event_type="bulk_deletion",
                        severity="Critical",
                        description=f"{len(deletion_events)} deletion events were observed for one principal.",
                        principal_email=principal_email,
                        resource_name=None,
                        evidence={"deletion_count": len(deletion_events), "events": deletion_events[:10]},
                    )
                )

        results = [event.model_dump(mode="json") for event in suspicious_events]
        logger.info("Identified %s suspicious audit log events", len(results))
        return results
    except Exception:  # noqa: BLE001 - tools must catch and log all analysis failures.
        logger.exception("Failed to analyze suspicious activity.")
        return []

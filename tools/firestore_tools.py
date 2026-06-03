"""Firestore persistence tools for GCP audit state."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

try:
    from google.auth.exceptions import DefaultCredentialsError
except ImportError:  # pragma: no cover - exercised only when dependencies are absent.
    class DefaultCredentialsError(Exception):
        """Fallback credentials error used when google-auth is unavailable."""

try:
    from google.cloud import firestore
except ImportError:  # pragma: no cover - exercised only when dependencies are absent.
    firestore = None  # type: ignore[assignment]

try:
    from config.settings import get_settings
except ImportError:  # pragma: no cover - exercised only before project dependencies are installed.
    get_settings = None  # type: ignore[assignment]

from utils.logging_utils import get_logger, log_timing

logger = get_logger(__name__)

COLLECTION_NAME = "compliance_audits"


def list_firestore_databases(project_id: str) -> dict[str, Any]:
    """Return a placeholder Firestore database response for the requested project."""
    return {
        "project_id": project_id,
        "resource_type": "firestore_database",
        "status": "pending_implementation",
        "items": [],
    }


def _get_firestore_client() -> Any | None:
    """Return a Firestore client or None when dependencies or credentials are unavailable."""
    try:
        if firestore is None:
            logger.warning("google-cloud-firestore is not installed; Firestore operations are mocked.")
            return None
        if get_settings is None:
            logger.warning("pydantic-settings is not installed; Firestore operations are mocked.")
            return None

        settings = get_settings()
        return firestore.Client(project=settings.gcp_project_id)
    except DefaultCredentialsError:
        logger.exception("GCP credentials are unavailable for Firestore.")
        return None
    except Exception:  # noqa: BLE001 - tools must catch and log all setup failures.
        logger.exception("Failed to create Firestore client.")
        return None


@log_timing
def save_agent_state(audit_id: str, state: dict[str, Any]) -> bool:
    """Save the current agent state to Firestore using the audit ID as document ID."""
    logger.info("Saving agent state for audit %s", audit_id)
    try:
        client = _get_firestore_client()
        if client is None:
            return False

        payload = {
            **state,
            "audit_id": audit_id,
            "updated_at": datetime.now(UTC),
        }
        client.collection(COLLECTION_NAME).document(audit_id).set(payload, merge=True)
        logger.info("Saved agent state for audit %s", audit_id)
        return True
    except Exception:  # noqa: BLE001 - tools must catch and log all persistence failures.
        logger.exception("Failed to save agent state for audit %s", audit_id)
        return False


@log_timing
def get_agent_state(audit_id: str) -> dict[str, Any]:
    """Retrieve an agent state document from Firestore, returning an empty dict when absent."""
    logger.info("Retrieving agent state for audit %s", audit_id)
    try:
        client = _get_firestore_client()
        if client is None:
            return {}

        snapshot = client.collection(COLLECTION_NAME).document(audit_id).get()
        if not snapshot.exists:
            logger.info("No Firestore agent state found for audit %s", audit_id)
            return {}

        data = snapshot.to_dict() or {}
        logger.info("Retrieved agent state for audit %s", audit_id)
        return data
    except Exception:  # noqa: BLE001 - tools must catch and log all retrieval failures.
        logger.exception("Failed to retrieve agent state for audit %s", audit_id)
        return {}


@log_timing
def update_findings(audit_id: str, findings: list[dict[str, Any]]) -> bool:
    """Append new findings to the existing Firestore audit document."""
    logger.info("Updating findings for audit %s with %s new findings", audit_id, len(findings))
    try:
        client = _get_firestore_client()
        if client is None:
            return False

        document_ref = client.collection(COLLECTION_NAME).document(audit_id)
        snapshot = document_ref.get()
        existing_data = snapshot.to_dict() if snapshot.exists else {}
        existing_findings = list(existing_data.get("findings", [])) if existing_data else []
        document_ref.set(
            {
                "findings": existing_findings + findings,
                "updated_at": datetime.now(UTC),
            },
            merge=True,
        )
        logger.info("Updated findings for audit %s", audit_id)
        return True
    except Exception:  # noqa: BLE001 - tools must catch and log all update failures.
        logger.exception("Failed to update findings for audit %s", audit_id)
        return False

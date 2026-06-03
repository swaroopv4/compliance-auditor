"""BigQuery evidence collection and persistence tools for GCP audits."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

try:
    from google.auth.exceptions import DefaultCredentialsError
except ImportError:  # pragma: no cover - exercised only when dependencies are absent.
    class DefaultCredentialsError(Exception):
        """Fallback credentials error used when google-auth is unavailable."""

try:
    from google.cloud import bigquery
    from google.cloud.exceptions import NotFound
except ImportError:  # pragma: no cover - exercised only when dependencies are absent.
    bigquery = None  # type: ignore[assignment]
    NotFound = Exception  # type: ignore[assignment]

from utils.logging_utils import get_logger, log_timing

logger = get_logger(__name__)

AUDIT_DATASET_ID = "compliance_audits"
AUDIT_RESULTS_TABLE_ID = "audit_results"


def list_bigquery_datasets(project_id: str) -> dict[str, Any]:
    """Return a placeholder BigQuery dataset response for the requested project."""
    return {
        "project_id": project_id,
        "resource_type": "bigquery_dataset",
        "status": "pending_implementation",
        "items": [],
    }


@log_timing
def query_audit_logs(project_id: str, query: str) -> list[dict[str, Any]]:
    """Execute a BigQuery SQL query against audit logs with a 30 second timeout."""
    logger.info("Executing BigQuery audit log query for project %s", project_id)
    try:
        if bigquery is None:
            logger.warning("google-cloud-bigquery is not installed; returning mock query result.")
            return []

        client = bigquery.Client(project=project_id)
        job_config = bigquery.QueryJobConfig(use_legacy_sql=False)
        query_job = client.query(query, job_config=job_config)
        rows = query_job.result(timeout=30)
        results = [dict(row.items()) for row in rows]
        logger.info("BigQuery query returned %s rows for project %s", len(results), project_id)
        return results
    except DefaultCredentialsError:
        logger.exception("GCP credentials are unavailable for BigQuery query execution.")
        return []
    except Exception:  # noqa: BLE001 - tools must catch and log all GCP client failures.
        logger.exception("Failed to execute BigQuery audit query for project %s", project_id)
        return []


def _ensure_results_table(client: Any, project_id: str) -> str:
    """Create the audit results dataset and table if they do not already exist."""
    dataset_ref = bigquery.DatasetReference(project_id, AUDIT_DATASET_ID)
    table_ref = dataset_ref.table(AUDIT_RESULTS_TABLE_ID)

    try:
        client.get_dataset(dataset_ref)
    except NotFound:
        dataset = bigquery.Dataset(dataset_ref)
        dataset.location = "US"
        client.create_dataset(dataset)
        logger.info("Created BigQuery dataset %s.%s", project_id, AUDIT_DATASET_ID)

    try:
        client.get_table(table_ref)
    except NotFound:
        schema = [
            bigquery.SchemaField("audit_id", "STRING", mode="REQUIRED"),
            bigquery.SchemaField("project_id", "STRING", mode="REQUIRED"),
            bigquery.SchemaField("frameworks", "STRING", mode="REPEATED"),
            bigquery.SchemaField("executive_summary", "STRING"),
            bigquery.SchemaField("findings_json", "STRING"),
            bigquery.SchemaField("risk_scores_json", "STRING"),
            bigquery.SchemaField("recommendations", "STRING", mode="REPEATED"),
            bigquery.SchemaField("generated_at", "TIMESTAMP"),
            bigquery.SchemaField("raw_report", "STRING"),
        ]
        table = bigquery.Table(table_ref, schema=schema)
        client.create_table(table)
        logger.info("Created BigQuery table %s.%s.%s", project_id, AUDIT_DATASET_ID, AUDIT_RESULTS_TABLE_ID)

    return f"{project_id}.{AUDIT_DATASET_ID}.{AUDIT_RESULTS_TABLE_ID}"


@log_timing
def store_audit_results(project_id: str, audit_id: str, results: dict[str, Any]) -> bool:
    """Store audit results in BigQuery, creating the destination table if needed."""
    logger.info("Storing audit results %s for project %s in BigQuery", audit_id, project_id)
    try:
        if bigquery is None:
            logger.warning("google-cloud-bigquery is not installed; skipping BigQuery persistence.")
            return False

        client = bigquery.Client(project=project_id)
        table_id = _ensure_results_table(client, project_id)
        row = {
            "audit_id": audit_id,
            "project_id": project_id,
            "frameworks": results.get("frameworks", []),
            "executive_summary": results.get("executive_summary", ""),
            "findings_json": json.dumps(results.get("findings", []), default=str),
            "risk_scores_json": json.dumps(results.get("risk_scores", []), default=str),
            "recommendations": results.get("recommendations", []),
            "generated_at": results.get("generated_at", datetime.now(UTC).isoformat()),
            "raw_report": results.get("raw_report", results.get("final_report", "")),
        }
        errors = client.insert_rows_json(table_id, [row])
        if errors:
            logger.error("BigQuery insert failed for audit %s: %s", audit_id, errors)
            return False

        logger.info("Stored audit results %s in BigQuery table %s", audit_id, table_id)
        return True
    except DefaultCredentialsError:
        logger.exception("GCP credentials are unavailable for BigQuery persistence.")
        return False
    except Exception:  # noqa: BLE001 - tools must catch and log all GCP client failures.
        logger.exception("Failed to store audit results %s for project %s", audit_id, project_id)
        return False

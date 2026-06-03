"""Tests for placeholder GCP evidence collection tools."""

from __future__ import annotations

from tools.bigquery_tools import list_bigquery_datasets
from tools.firestore_tools import list_firestore_databases
from tools.iam_tools import list_iam_policies
from tools.logging_tools import list_logging_sinks


def test_iam_tool_returns_project_scoped_response() -> None:
    """Verify the IAM tool returns the expected placeholder response shape."""
    response = list_iam_policies("example-project")

    assert response["project_id"] == "example-project"
    assert response["resource_type"] == "iam_policy"
    assert response["items"] == []


def test_logging_tool_returns_project_scoped_response() -> None:
    """Verify the logging tool returns the expected placeholder response shape."""
    response = list_logging_sinks("example-project")

    assert response["project_id"] == "example-project"
    assert response["resource_type"] == "logging_sink"
    assert response["items"] == []


def test_bigquery_tool_returns_project_scoped_response() -> None:
    """Verify the BigQuery tool returns the expected placeholder response shape."""
    response = list_bigquery_datasets("example-project")

    assert response["project_id"] == "example-project"
    assert response["resource_type"] == "bigquery_dataset"
    assert response["items"] == []


def test_firestore_tool_returns_project_scoped_response() -> None:
    """Verify the Firestore tool returns the expected placeholder response shape."""
    response = list_firestore_databases("example-project")

    assert response["project_id"] == "example-project"
    assert response["resource_type"] == "firestore_database"
    assert response["items"] == []


"""Shared LangGraph state schema for compliance audit workflows."""

from __future__ import annotations

from typing import Any, TypedDict


class AuditState(TypedDict):
    """State passed between audit agents during a compliance workflow."""

    project_id: str
    audit_id: str
    frameworks: list[str]
    evidence: dict[str, Any]
    policy_violations: list[dict[str, Any]]
    risk_scores: dict[str, Any]
    final_report: str
    current_agent: str
    errors: list[str]
    status: str


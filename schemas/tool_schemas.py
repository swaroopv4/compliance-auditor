"""Pydantic schemas for validating compliance audit tool data."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class ProjectToolInput(BaseModel):
    """Input schema for GCP project-scoped audit tools."""

    project_id: str = Field(..., min_length=1, description="GCP project identifier.")


class ToolEvidenceResponse(BaseModel):
    """Standard response schema for evidence collection tools."""

    project_id: str = Field(..., description="GCP project identifier.")
    resource_type: str = Field(..., description="Type of GCP resource collected.")
    status: str = Field(..., description="Collection status for the tool response.")
    items: list[dict[str, Any]] = Field(default_factory=list, description="Collected evidence items.")


class IamBinding(BaseModel):
    """IAM role binding extracted from a GCP resource policy."""

    role: str = Field(..., description="IAM role assigned by the binding.")
    members: list[str] = Field(default_factory=list, description="Members granted the role.")


class IamPolicyResult(BaseModel):
    """Structured IAM policy result for a GCP resource."""

    project_id: str = Field(..., description="GCP project identifier.")
    resource_name: str = Field(..., description="Resource that owns the IAM policy.")
    bindings: list[IamBinding] = Field(default_factory=list, description="IAM role bindings.")
    etag: str | None = Field(default=None, description="IAM policy etag when available.")
    status: str = Field(default="success", description="Collection status.")
    error: str | None = Field(default=None, description="Error message when collection fails.")


class LogEntry(BaseModel):
    """Normalized security-relevant Cloud Logging entry."""

    log_name: str = Field(default="", description="Source log name.")
    timestamp: datetime | None = Field(default=None, description="Event timestamp.")
    severity: str = Field(default="DEFAULT", description="Cloud Logging severity.")
    principal_email: str | None = Field(default=None, description="Principal associated with the event.")
    method_name: str | None = Field(default=None, description="GCP API method name.")
    resource_name: str | None = Field(default=None, description="Target resource name.")
    message: str = Field(default="", description="Human-readable event message.")
    payload: dict[str, Any] = Field(default_factory=dict, description="Normalized payload fields.")


class SuspiciousEvent(BaseModel):
    """Security event flagged by audit log analysis."""

    event_type: str = Field(..., description="Suspicious event category.")
    severity: str = Field(..., description="Severity label for the event.")
    description: str = Field(..., description="Explanation of why the event is suspicious.")
    principal_email: str | None = Field(default=None, description="Principal associated with the event.")
    resource_name: str | None = Field(default=None, description="Affected resource.")
    timestamp: datetime | None = Field(default=None, description="Representative event timestamp.")
    evidence: dict[str, Any] = Field(default_factory=dict, description="Supporting event evidence.")


class AuditFinding(BaseModel):
    """Compliance finding detected by policy analysis."""

    finding_id: str = Field(..., description="Stable finding identifier.")
    framework: str = Field(..., description="Compliance framework related to the finding.")
    control: str = Field(..., description="Framework control or policy area.")
    title: str = Field(..., description="Short finding title.")
    description: str = Field(..., description="Detailed finding description.")
    resource: str | None = Field(default=None, description="Impacted resource.")
    evidence: dict[str, Any] = Field(default_factory=dict, description="Evidence supporting the finding.")
    recommendation: str = Field(..., description="Recommended remediation.")


class RiskScore(BaseModel):
    """CVSS-style risk score for an audit finding."""

    finding_id: str = Field(..., description="Finding identifier.")
    severity: str = Field(..., description="Critical, High, Medium, or Low.")
    score: float = Field(..., ge=0.0, le=10.0, description="Normalized risk score.")
    rationale: str = Field(..., description="Reasoning behind the score.")
    factors: dict[str, Any] = Field(default_factory=dict, description="Scoring factors.")


class AuditReport(BaseModel):
    """Structured compliance audit report."""

    audit_id: str = Field(..., description="Audit identifier.")
    project_id: str = Field(..., description="Audited GCP project identifier.")
    frameworks: list[str] = Field(default_factory=list, description="Frameworks included in the audit.")
    executive_summary: str = Field(..., description="Executive-level audit summary.")
    findings: list[AuditFinding] = Field(default_factory=list, description="Detailed findings.")
    risk_scores: list[RiskScore] = Field(default_factory=list, description="Risk scores for findings.")
    recommendations: list[str] = Field(default_factory=list, description="Prioritized remediation steps.")
    generated_at: datetime = Field(default_factory=datetime.utcnow, description="Report generation timestamp.")

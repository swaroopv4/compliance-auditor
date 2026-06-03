"""FastAPI entry point for the Autonomous Compliance Auditor service."""

from __future__ import annotations

from typing import Literal

from fastapi import FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from config.settings import Settings, get_settings
from graph.runner import run_audit
from tools.firestore_tools import get_agent_state
from utils.logging_utils import configure_logging


configure_logging()


class AuditRequest(BaseModel):
    """Request model for starting a project compliance audit."""

    project_id: str = Field(..., min_length=1, description="GCP project ID to audit.")
    frameworks: list[Literal["SOC2", "HIPAA", "GDPR"]] = Field(
        default_factory=lambda: ["SOC2", "HIPAA", "GDPR"],
        description="Compliance frameworks to evaluate.",
    )


class AuditResponse(BaseModel):
    """Response model returned when an audit run completes or fails."""

    audit_id: str = Field(..., description="Unique audit identifier.")
    project_id: str = Field(..., description="GCP project ID being audited.")
    status: str = Field(..., description="Current audit status.")
    summary: dict[str, object] = Field(default_factory=dict, description="Audit execution summary.")


class AuditStatusResponse(BaseModel):
    """Response model for retrieving stored audit status."""

    audit_id: str = Field(..., description="Unique audit identifier.")
    project_id: str | None = Field(default=None, description="GCP project ID that was audited.")
    status: str = Field(..., description="Current audit status.")
    current_agent: str | None = Field(default=None, description="Most recent graph agent.")
    errors: list[str] = Field(default_factory=list, description="Errors recorded during the audit.")


class AuditReportResponse(BaseModel):
    """Response model for retrieving a completed audit report."""

    audit_id: str = Field(..., description="Unique audit identifier.")
    report: str = Field(..., description="Full generated audit report.")


class RootResponse(BaseModel):
    """Response model for service metadata."""

    project: str = Field(..., description="Service project name.")
    status: str = Field(..., description="Service status.")
    environment: str = Field(..., description="Runtime environment.")


class HealthResponse(BaseModel):
    """Response model for service health checks."""

    status: str = Field(..., description="Service health status.")


# Create the FastAPI application and register middleware.
app = FastAPI(
    title="Autonomous Compliance Auditor",
    description="Multi-agent AI service for auditing GCP compliance posture.",
    version="0.1.0",
)

# Allow cross-origin requests for local development and future UI integration.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/", response_model=RootResponse)
def read_root() -> RootResponse:
    """Return basic service metadata and runtime status."""
    settings: Settings = get_settings()
    return RootResponse(
        project="Autonomous Compliance Auditor",
        status="running",
        environment=settings.environment,
    )


@app.get("/health", response_model=HealthResponse)
def read_health() -> HealthResponse:
    """Return a lightweight health check response."""
    return HealthResponse(status="healthy")


@app.post("/audit", response_model=AuditResponse)
def create_audit(request: AuditRequest) -> AuditResponse:
    """Run a compliance audit through the LangGraph workflow."""
    try:
        final_state = run_audit(project_id=request.project_id, frameworks=list(request.frameworks))
        response = AuditResponse(
            audit_id=final_state["audit_id"],
            project_id=final_state["project_id"],
            status=final_state["status"],
            summary={
                "frameworks": final_state.get("frameworks", []),
                "findings_count": len(final_state.get("policy_violations", [])),
                "risk_summary": final_state.get("risk_scores", {}).get("summary", {}),
                "errors": final_state.get("errors", []),
            },
        )
        if final_state.get("status") == "failed":
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=response.model_dump(),
            )
        return response
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001 - API must gracefully handle orchestration failures.
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"message": "Audit execution failed.", "error": str(exc)},
        ) from exc


@app.get("/audit/{audit_id}", response_model=AuditStatusResponse)
def read_audit_status(audit_id: str) -> AuditStatusResponse:
    """Retrieve audit status from Firestore by audit ID."""
    state = get_agent_state(audit_id)
    if not state:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"message": f"Audit {audit_id} was not found."},
        )

    return AuditStatusResponse(
        audit_id=audit_id,
        project_id=state.get("project_id"),
        status=str(state.get("status", "unknown")),
        current_agent=state.get("current_agent"),
        errors=list(state.get("errors", [])),
    )


@app.get("/audit/{audit_id}/report", response_model=AuditReportResponse)
def read_audit_report(audit_id: str) -> AuditReportResponse:
    """Retrieve the full audit report from Firestore by audit ID."""
    state = get_agent_state(audit_id)
    if not state:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"message": f"Audit {audit_id} was not found."},
        )

    report = str(state.get("final_report", ""))
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"message": f"Audit {audit_id} does not have a report yet."},
        )

    return AuditReportResponse(audit_id=audit_id, report=report)

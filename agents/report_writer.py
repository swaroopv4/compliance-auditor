"""Report writing agent for audit output generation."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from schemas.agent_state import AuditState
from schemas.tool_schemas import AuditFinding, AuditReport, RiskScore
from utils.logging_utils import get_logger, log_timing

try:
    from langchain_google_vertexai import ChatVertexAI
except ImportError:  # pragma: no cover - exercised only when dependencies are absent.
    ChatVertexAI = None  # type: ignore[assignment]

try:
    from config.settings import get_settings
except ImportError:  # pragma: no cover - exercised only before project dependencies are installed.
    get_settings = None  # type: ignore[assignment]

logger = get_logger(__name__)


class ReportWriterAgent:
    """Produces final human-readable compliance audit reports."""

    def write(self, state: AuditState) -> AuditState:
        """Generate the final audit report and update audit state."""
        return write_report(state)


def build_report_writer_agent() -> ReportWriterAgent:
    """Create a report writer agent instance."""
    return ReportWriterAgent()


def _append_error(state: AuditState, message: str) -> None:
    """Append an error message to the mutable audit state."""
    state["errors"] = [*state.get("errors", []), message]


def _build_vertex_llm() -> object | None:
    """Create a Gemini chat model using Vertex AI settings."""
    try:
        if ChatVertexAI is None:
            logger.warning("langchain-google-vertexai is not installed; using local report generation.")
            return None
        if get_settings is None:
            logger.warning("pydantic-settings is not installed; using local report generation.")
            return None

        settings = get_settings()
        return ChatVertexAI(
            model_name=settings.vertex_ai_model,
            project=settings.gcp_project_id,
            location=settings.gcp_region,
            temperature=0.2,
        )
    except Exception:  # noqa: BLE001 - reports should still be generated locally if Gemini is unavailable.
        logger.exception("Failed to initialize Vertex AI Gemini model for report writing.")
        return None


def _coerce_findings(findings: list[dict[str, object]]) -> list[AuditFinding]:
    """Convert raw finding dictionaries into AuditFinding models where possible."""
    coerced: list[AuditFinding] = []
    for finding in findings:
        try:
            coerced.append(AuditFinding(**finding))
        except Exception:  # noqa: BLE001 - malformed findings should not block report generation.
            logger.exception("Skipping malformed finding during report generation.")
    return coerced


def _coerce_scores(risk_scores: dict[str, object]) -> list[RiskScore]:
    """Convert raw risk score dictionaries into RiskScore models where possible."""
    scores = risk_scores.get("scores", []) if isinstance(risk_scores, dict) else []
    coerced: list[RiskScore] = []
    for score in scores:
        if not isinstance(score, dict):
            continue
        try:
            coerced.append(RiskScore(**score))
        except Exception:  # noqa: BLE001 - malformed scores should not block report generation.
            logger.exception("Skipping malformed risk score during report generation.")
    return coerced


def _local_markdown_report(state: AuditState) -> str:
    """Generate a deterministic markdown report without external LLM calls."""
    findings = state.get("policy_violations", [])
    risk_summary = state.get("risk_scores", {}).get("summary", {})
    recommendations = [
        str(finding.get("recommendation"))
        for finding in findings
        if isinstance(finding, dict) and finding.get("recommendation")
    ]
    lines = [
        "# Autonomous Compliance Audit Report",
        "",
        "## Executive Summary",
        (
            f"Audit `{state['audit_id']}` reviewed project `{state['project_id']}` "
            f"for {', '.join(state.get('frameworks', []))}. "
            f"{len(findings)} policy findings were identified."
        ),
        "",
        "## Risk Scores",
        f"- Critical: {risk_summary.get('critical', 0)}",
        f"- High: {risk_summary.get('high', 0)}",
        f"- Medium: {risk_summary.get('medium', 0)}",
        f"- Low: {risk_summary.get('low', 0)}",
        "",
        "## Findings",
    ]

    if not findings:
        lines.append("No policy violations were detected from the collected Phase 2 evidence.")
    for finding in findings:
        lines.extend(
            [
                f"### {finding.get('title', 'Untitled finding')}",
                f"- Framework: {finding.get('framework', 'Unmapped')}",
                f"- Control: {finding.get('control', 'Unmapped')}",
                f"- Resource: {finding.get('resource', 'N/A')}",
                f"- Description: {finding.get('description', '')}",
                f"- Recommendation: {finding.get('recommendation', '')}",
                "",
            ]
        )

    lines.extend(["## Recommendations"])
    if recommendations:
        lines.extend(f"- {recommendation}" for recommendation in recommendations)
    else:
        lines.append("- Continue monitoring IAM permissions and audit logs.")

    return "\n".join(lines)


def _gemini_report(state: AuditState) -> str | None:
    """Use Gemini via Vertex AI to generate a structured compliance audit report."""
    llm = _build_vertex_llm()
    if llm is None:
        return None

    try:
        prompt = (
            "Generate a structured compliance audit report with these sections: "
            "executive summary, findings, risk scores, and recommendations. "
            "Use concise, audit-ready language and cite evidence from the state.\n\n"
            f"Audit state: {json.dumps(state, default=str)}"
        )
        response = llm.invoke(prompt)
        return str(getattr(response, "content", response))
    except Exception:  # noqa: BLE001 - local report fallback is required.
        logger.exception("Gemini report generation failed; using local report generation.")
        return None


@log_timing
def write_report(state: AuditState) -> AuditState:
    """Generate the final audit report and mark the audit complete."""
    logger.info("Writing final report for audit %s", state.get("audit_id"))
    updated_state: AuditState = dict(state)
    updated_state["current_agent"] = "report_writer"
    updated_state["status"] = "writing_report"

    try:
        report_text = _gemini_report(updated_state) or _local_markdown_report(updated_state)
        report_model = AuditReport(
            audit_id=state["audit_id"],
            project_id=state["project_id"],
            frameworks=state.get("frameworks", []),
            executive_summary=f"Audit completed with {len(state.get('policy_violations', []))} findings.",
            findings=_coerce_findings(state.get("policy_violations", [])),
            risk_scores=_coerce_scores(state.get("risk_scores", {})),
            recommendations=[
                str(finding.get("recommendation"))
                for finding in state.get("policy_violations", [])
                if isinstance(finding, dict) and finding.get("recommendation")
            ],
            generated_at=datetime.now(UTC),
        )
        updated_state["final_report"] = f"{report_text}\n\n<!-- structured_report={report_model.model_dump_json()} -->"
        updated_state["status"] = "complete"
        logger.info("Final report completed for audit %s", state.get("audit_id"))
    except Exception as exc:  # noqa: BLE001 - agents should preserve graph state on failures.
        logger.exception("Report writing failed for audit %s", state.get("audit_id"))
        _append_error(updated_state, f"report_writer: {exc}")
        updated_state["status"] = "report_writing_failed"

    return updated_state

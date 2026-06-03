"""Risk scoring agent for compliance findings."""

from __future__ import annotations

from typing import Any

from schemas.agent_state import AuditState
from schemas.tool_schemas import RiskScore
from utils.logging_utils import get_logger, log_timing

logger = get_logger(__name__)


class RiskScorerAgent:
    """Assigns risk scores to detected compliance violations."""

    def score(self, state: AuditState) -> AuditState:
        """Score policy violations and update audit state."""
        return score_risks(state)


def build_risk_scorer_agent() -> RiskScorerAgent:
    """Create a risk scorer agent instance."""
    return RiskScorerAgent()


def _append_error(state: AuditState, message: str) -> None:
    """Append an error message to the mutable audit state."""
    state["errors"] = [*state.get("errors", []), message]


def _severity_from_score(score: float) -> str:
    """Convert a numeric risk score into a severity label."""
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    return "Low"


def _score_violation(violation: dict[str, Any]) -> RiskScore:
    """Score one compliance violation using CVSS-style impact and exploitability factors."""
    evidence = violation.get("evidence", {}) if isinstance(violation.get("evidence"), dict) else {}
    text = " ".join(
        str(value).lower()
        for value in [
            violation.get("title", ""),
            violation.get("description", ""),
            violation.get("control", ""),
            evidence.get("violation", ""),
            evidence.get("member", ""),
            evidence.get("role", ""),
            evidence.get("event_type", ""),
        ]
    )

    impact = 3.0
    exploitability = 2.0
    scope = 1.0

    if "allusers" in text or "public" in text:
        impact += 2.5
        exploitability += 2.0
        scope += 1.0
    if "owner" in text:
        impact += 2.5
        exploitability += 1.0
    elif "editor" in text or "permission" in text:
        impact += 1.8
        exploitability += 0.8
    if "bulk_deletion" in text or "deletion" in text:
        impact += 2.0
    if "after_hours" in text or "after-hours" in text:
        exploitability += 0.7

    score = min(10.0, round(impact + exploitability + scope, 1))
    severity = _severity_from_score(score)
    finding_id = str(violation.get("finding_id", "unknown-finding"))
    return RiskScore(
        finding_id=finding_id,
        severity=severity,
        score=score,
        rationale=(
            "Score is based on CVSS-style impact, exploitability, and scope factors "
            "derived from the finding evidence."
        ),
        factors={
            "impact": round(impact, 1),
            "exploitability": round(exploitability, 1),
            "scope": round(scope, 1),
        },
    )


@log_timing
def score_risks(state: AuditState) -> AuditState:
    """Score all policy violations as Critical, High, Medium, or Low."""
    logger.info("Scoring risks for audit %s", state.get("audit_id"))
    updated_state: AuditState = dict(state)
    updated_state["current_agent"] = "risk_scorer"
    updated_state["status"] = "scoring_risks"

    try:
        violations = state.get("policy_violations", [])
        scores = [_score_violation(violation).model_dump() for violation in violations]
        summary = {
            "critical": sum(1 for score in scores if score["severity"] == "Critical"),
            "high": sum(1 for score in scores if score["severity"] == "High"),
            "medium": sum(1 for score in scores if score["severity"] == "Medium"),
            "low": sum(1 for score in scores if score["severity"] == "Low"),
            "total": len(scores),
        }
        updated_state["risk_scores"] = {"scores": scores, "summary": summary}
        updated_state["status"] = "risks_scored"
        logger.info("Risk scorer produced %s scores", len(scores))
    except Exception as exc:  # noqa: BLE001 - agents should preserve graph state on failures.
        logger.exception("Risk scoring failed for audit %s", state.get("audit_id"))
        _append_error(updated_state, f"risk_scorer: {exc}")
        updated_state["status"] = "risk_scoring_failed"

    return updated_state

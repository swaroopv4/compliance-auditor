"""Evidence collection agent for cloud compliance audits."""

from __future__ import annotations

from typing import Any

from schemas.agent_state import AuditState
from tools.iam_tools import check_iam_policies, check_public_access, find_overprivileged_accounts
from tools.logging_tools import find_suspicious_activity, get_audit_logs
from utils.logging_utils import get_logger, log_timing

logger = get_logger(__name__)


class EvidenceCollectorAgent:
    """Collects infrastructure evidence required for compliance evaluation."""

    def collect(self, state: AuditState) -> AuditState:
        """Collect IAM and audit log evidence into the audit state."""
        return collect_evidence(state)


def build_evidence_collector_agent() -> EvidenceCollectorAgent:
    """Create an evidence collector agent instance."""
    return EvidenceCollectorAgent()


def _append_error(state: AuditState, message: str) -> None:
    """Append an error message to the mutable audit state."""
    state["errors"] = [*state.get("errors", []), message]


@log_timing
def collect_evidence(state: AuditState) -> AuditState:
    """Collect IAM and logging evidence, then store it in the audit state."""
    project_id = state["project_id"]
    logger.info("Collecting compliance evidence for project %s", project_id)
    updated_state: AuditState = dict(state)
    updated_state["current_agent"] = "evidence_collector"
    updated_state["status"] = "collecting_evidence"

    try:
        iam_policy = check_iam_policies(project_id)
        overprivileged_accounts = find_overprivileged_accounts(project_id)
        public_access = check_public_access(project_id)
        audit_logs = get_audit_logs(project_id)
        suspicious_activity = find_suspicious_activity(audit_logs)

        updated_state["evidence"] = {
            **state.get("evidence", {}),
            "iam_policy": iam_policy,
            "overprivileged_accounts": overprivileged_accounts,
            "public_access": public_access,
            "audit_logs": audit_logs,
            "suspicious_activity": suspicious_activity,
        }
        updated_state["status"] = "evidence_collected"
        logger.info("Collected compliance evidence for project %s", project_id)
    except Exception as exc:  # noqa: BLE001 - agents should preserve graph state on failures.
        logger.exception("Evidence collection failed for project %s", project_id)
        _append_error(updated_state, f"evidence_collector: {exc}")
        updated_state["status"] = "evidence_collection_failed"

    return updated_state

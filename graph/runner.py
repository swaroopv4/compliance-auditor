"""Runner utilities for executing compliance audit graphs."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from graph.audit_graph import compiled_audit_graph
from schemas.agent_state import AuditState
from tools.firestore_tools import save_agent_state
from utils.logging_utils import audit_log_context, get_logger, log_timing

logger = get_logger(__name__)


def _initial_state(project_id: str, frameworks: list[str], audit_id: str) -> AuditState:
    """Create the initial AuditState for a new audit run."""
    return {
        "project_id": project_id,
        "audit_id": audit_id,
        "frameworks": frameworks,
        "evidence": {},
        "policy_violations": [],
        "risk_scores": {},
        "final_report": "",
        "current_agent": "runner",
        "errors": [],
        "status": "initialized",
    }


def _save_state(audit_id: str, state: AuditState) -> None:
    """Persist audit state to Firestore while keeping graph execution resilient."""
    try:
        saved = save_agent_state(audit_id, dict(state))
        if saved:
            logger.info("Persisted audit %s state after %s", audit_id, state.get("current_agent"))
        else:
            logger.warning("Audit %s state was not persisted; Firestore may be unavailable.", audit_id)
    except Exception:  # noqa: BLE001 - persistence failure should not crash audit execution.
        logger.exception("Failed to persist audit %s state.", audit_id)


@log_timing
def run_audit(project_id: str, frameworks: list[str]) -> AuditState:
    """Create an audit state, execute the compiled graph, and return the final state."""
    audit_id = str(uuid4())
    with audit_log_context(audit_id):
        logger.info("Starting audit %s for project %s", audit_id, project_id)
        state = _initial_state(project_id=project_id, frameworks=frameworks, audit_id=audit_id)
        _save_state(audit_id, state)

        config: dict[str, Any] = {"configurable": {"thread_id": audit_id}}
        try:
            final_state = state
            stream = getattr(compiled_audit_graph, "stream", None)
            if callable(stream):
                for step_state in compiled_audit_graph.stream(state, config=config, stream_mode="values"):
                    if isinstance(step_state, dict):
                        final_state = step_state
                        _save_state(audit_id, final_state)
            else:
                final_state = compiled_audit_graph.invoke(state, config=config)
                _save_state(audit_id, final_state)

            _save_state(audit_id, final_state)
            logger.info("Completed audit %s with status %s", audit_id, final_state.get("status"))
            return final_state
        except Exception as exc:  # noqa: BLE001 - runner must gracefully convert graph failures into state.
            logger.exception("Audit graph execution failed for audit %s", audit_id)
            failed_state: AuditState = {
                **state,
                "current_agent": "runner",
                "errors": [*state.get("errors", []), f"runner: {exc}"],
                "status": "failed",
            }
            _save_state(audit_id, failed_state)
            return failed_state

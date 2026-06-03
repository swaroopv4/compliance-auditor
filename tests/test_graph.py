"""Tests for the LangGraph audit orchestration layer."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Iterator

import pytest

from graph import audit_graph
from graph.runner import run_audit
from schemas.agent_state import AuditState


@pytest.fixture
def mock_state() -> AuditState:
    """Create a reusable mock audit state for graph tests."""
    return {
        "project_id": "mock-project",
        "audit_id": "mock-audit",
        "frameworks": ["SOC2", "HIPAA", "GDPR"],
        "evidence": {},
        "policy_violations": [],
        "risk_scores": {},
        "final_report": "",
        "current_agent": "test",
        "errors": [],
        "status": "initialized",
    }


def test_full_graph_runs_end_to_end_with_mocked_gcp_calls(
    monkeypatch: pytest.MonkeyPatch,
    mock_state: AuditState,
) -> None:
    """Verify the complete graph reaches a completed report with mocked agent calls."""

    def mock_collect(state: AuditState) -> AuditState:
        """Mock evidence collection."""
        return {**state, "current_agent": "evidence_collector", "status": "evidence_collected", "evidence": {"iam": []}}

    def mock_check(state: AuditState) -> AuditState:
        """Mock policy checking."""
        return {
            **state,
            "current_agent": "policy_checker",
            "status": "policies_checked",
            "policy_violations": [{"finding_id": "finding-1", "title": "Mock finding"}],
        }

    def mock_score(state: AuditState) -> AuditState:
        """Mock risk scoring."""
        return {
            **state,
            "current_agent": "risk_scorer",
            "status": "risks_scored",
            "risk_scores": {"summary": {"high": 1, "total": 1}, "scores": []},
        }

    def mock_report(state: AuditState) -> AuditState:
        """Mock report writing."""
        return {**state, "current_agent": "report_writer", "status": "complete", "final_report": "mock report"}

    monkeypatch.setattr(audit_graph, "collect_evidence", mock_collect)
    monkeypatch.setattr(audit_graph, "check_policies", mock_check)
    monkeypatch.setattr(audit_graph, "score_risks", mock_score)
    monkeypatch.setattr(audit_graph, "write_report", mock_report)

    graph = audit_graph.build_audit_graph()
    final_state = graph.invoke(mock_state, config={"configurable": {"thread_id": "mock-audit"}})

    assert final_state["status"] == "complete"
    assert final_state["final_report"] == "mock report"
    assert final_state["policy_violations"][0]["finding_id"] == "finding-1"


def test_error_handling_when_agent_fails(monkeypatch: pytest.MonkeyPatch, mock_state: AuditState) -> None:
    """Verify an agent exception routes to the error handler instead of crashing the graph."""

    def failing_collect(state: AuditState) -> AuditState:
        """Raise a synthetic agent failure."""
        raise RuntimeError("synthetic failure")

    monkeypatch.setattr(audit_graph, "collect_evidence", failing_collect)

    graph = audit_graph.build_audit_graph()
    final_state = graph.invoke(mock_state, config={"configurable": {"thread_id": "mock-audit-error"}})

    assert final_state["status"] == "failed"
    assert final_state["current_agent"] == "error_handler"
    assert any("synthetic failure" in error for error in final_state["errors"])


def test_state_is_correctly_passed_between_agents(
    monkeypatch: pytest.MonkeyPatch,
    mock_state: AuditState,
) -> None:
    """Verify each graph node receives state written by the previous node."""

    def mock_collect(state: AuditState) -> AuditState:
        """Write evidence to state."""
        return {**state, "status": "evidence_collected", "evidence": {"handoff": ["evidence"]}}

    def mock_check(state: AuditState) -> AuditState:
        """Read evidence and write violations."""
        assert state["evidence"]["handoff"] == ["evidence"]
        return {**state, "status": "policies_checked", "policy_violations": [{"finding_id": "handoff"}]}

    def mock_score(state: AuditState) -> AuditState:
        """Read violations and write scores."""
        assert state["policy_violations"][0]["finding_id"] == "handoff"
        return {**state, "status": "risks_scored", "risk_scores": {"summary": {"total": 1}}}

    def mock_report(state: AuditState) -> AuditState:
        """Read scores and write report."""
        assert state["risk_scores"]["summary"]["total"] == 1
        return {**state, "status": "complete", "final_report": "handoff complete"}

    monkeypatch.setattr(audit_graph, "collect_evidence", mock_collect)
    monkeypatch.setattr(audit_graph, "check_policies", mock_check)
    monkeypatch.setattr(audit_graph, "score_risks", mock_score)
    monkeypatch.setattr(audit_graph, "write_report", mock_report)

    graph = audit_graph.build_audit_graph()
    final_state = graph.invoke(mock_state, config={"configurable": {"thread_id": "mock-audit-handoff"}})

    assert final_state["final_report"] == "handoff complete"


def test_runner_saves_state_after_each_streamed_step(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify the runner persists each graph state emitted during execution."""
    saved_states: list[AuditState] = []

    class FakeCompiledGraph:
        """Fake graph that streams two state snapshots."""

        def stream(
            self,
            state: AuditState,
            config: dict[str, object] | None = None,
            stream_mode: str | None = None,
        ) -> Iterator[AuditState]:
            """Yield two graph states."""
            yield {**state, "current_agent": "evidence_collector", "status": "evidence_collected"}
            yield {**state, "current_agent": "report_writer", "status": "complete", "final_report": "done"}

    def fake_save_agent_state(audit_id: str, state: dict[str, object]) -> bool:
        """Capture persisted states."""
        saved_states.append(state)  # type: ignore[arg-type]
        return True

    monkeypatch.setattr("graph.runner.compiled_audit_graph", FakeCompiledGraph())
    monkeypatch.setattr("graph.runner.save_agent_state", fake_save_agent_state)

    final_state = run_audit(project_id="mock-project", frameworks=["SOC2"])

    assert final_state["status"] == "complete"
    assert len(saved_states) >= 3
    assert saved_states[-1]["current_agent"] == "report_writer"


@pytest.mark.skipif(
    os.getenv("RUN_REAL_GCP_TESTS") != "true"
    or not os.getenv("GOOGLE_APPLICATION_CREDENTIALS")
    or not Path(os.getenv("GOOGLE_APPLICATION_CREDENTIALS", "")).exists(),
    reason="Real GCP graph test requires RUN_REAL_GCP_TESTS=true and valid credentials.",
)
def test_graph_with_real_gcp_credentials() -> None:
    """Run the audit graph with real credentials when explicitly enabled."""
    final_state = run_audit(project_id="concise-metrics-485907-q1", frameworks=["SOC2"])

    assert final_state["audit_id"]
    assert final_state["project_id"] == "concise-metrics-485907-q1"
    assert final_state["status"] in {"complete", "failed"}


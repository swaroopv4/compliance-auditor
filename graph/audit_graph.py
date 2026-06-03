"""LangGraph orchestration layer for autonomous compliance audits."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from typing import Callable

from agents.evidence_collector import collect_evidence
from agents.policy_checker import check_policies
from agents.report_writer import write_report
from agents.risk_scorer import score_risks
from schemas.agent_state import AuditState
from utils.logging_utils import get_logger

try:
    from langgraph.checkpoint.memory import MemorySaver
    from langgraph.graph import END, START, StateGraph
except ImportError:  # pragma: no cover - fallback supports local tests before dependencies are installed.
    START = "__start__"
    END = "__end__"

    class MemorySaver:
        """Minimal in-memory checkpointer fallback used when LangGraph is unavailable."""

        def __init__(self) -> None:
            """Initialize the fallback checkpointer."""
            self.storage: dict[str, AuditState] = {}

    class _FallbackCompiledGraph:
        """Minimal compiled graph fallback with an invoke method."""

        def __init__(self, nodes: dict[str, Callable[[AuditState], AuditState]]) -> None:
            """Initialize the fallback compiled graph."""
            self.nodes = nodes

        def invoke(self, state: AuditState, config: dict[str, object] | None = None) -> AuditState:
            """Run the audit nodes sequentially until completion or error."""
            current_state = state
            for current_state in self.stream(state, config=config):
                continue
            return current_state

        def stream(
            self,
            state: AuditState,
            config: dict[str, object] | None = None,
            stream_mode: str | None = None,
        ) -> object:
            """Stream fallback graph states after each node."""
            current_state = state
            for node_name in ["evidence_collector", "policy_checker", "risk_scorer", "report_writer"]:
                current_state = self.nodes[node_name](current_state)
                if current_state.get("status") == "error":
                    yield self.nodes["error_handler"](current_state)
                    return
                yield current_state

    class StateGraph:
        """Minimal StateGraph fallback used only when LangGraph is unavailable."""

        def __init__(self, state_schema: type[AuditState]) -> None:
            """Initialize the fallback state graph."""
            self.state_schema = state_schema
            self.nodes: dict[str, Callable[[AuditState], AuditState]] = {}

        def add_node(self, name: str, node: Callable[[AuditState], AuditState]) -> None:
            """Register a fallback graph node."""
            self.nodes[name] = node

        def add_edge(self, start_key: str, end_key: str) -> None:
            """Record a fallback graph edge."""
            return None

        def add_conditional_edges(
            self,
            source: str,
            path: Callable[[AuditState], str],
            path_map: dict[str, str],
        ) -> None:
            """Record fallback conditional edges."""
            return None

        def compile(self, checkpointer: MemorySaver | None = None) -> _FallbackCompiledGraph:
            """Compile the fallback graph into a sequential runner."""
            return _FallbackCompiledGraph(self.nodes)


logger = get_logger(__name__)

NODE_TIMEOUT_SECONDS = 120
ERROR_STATUS = "error"


def _append_error(state: AuditState, message: str) -> AuditState:
    """Return audit state with an additional error message."""
    updated_state: AuditState = dict(state)
    updated_state["errors"] = [*state.get("errors", []), message]
    return updated_state


def _run_with_timeout(
    node_name: str,
    handler: Callable[[AuditState], AuditState],
    state: AuditState,
    timeout_seconds: int = NODE_TIMEOUT_SECONDS,
) -> AuditState:
    """Run a graph node with timeout and graceful failure handling."""
    logger.info("Graph transition entering node %s for audit %s", node_name, state.get("audit_id"))
    try:
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(handler, state)
            result = future.result(timeout=timeout_seconds)

        if result.get("status", "").endswith("_failed"):
            logger.error("Node %s returned failure status %s", node_name, result.get("status"))
            failed_state = _append_error(result, f"{node_name} returned status {result.get('status')}")
            failed_state["status"] = ERROR_STATUS
            failed_state["current_agent"] = node_name
            return failed_state

        logger.info("Graph transition leaving node %s with status %s", node_name, result.get("status"))
        return result
    except FutureTimeoutError:
        logger.exception("Node %s timed out after %s seconds", node_name, timeout_seconds)
        timed_out_state = _append_error(state, f"{node_name} timed out after {timeout_seconds} seconds")
        timed_out_state["status"] = ERROR_STATUS
        timed_out_state["current_agent"] = node_name
        return timed_out_state
    except Exception as exc:  # noqa: BLE001 - graph node failures must not crash the audit run.
        logger.exception("Node %s failed unexpectedly", node_name)
        failed_state = _append_error(state, f"{node_name}: {exc}")
        failed_state["status"] = ERROR_STATUS
        failed_state["current_agent"] = node_name
        return failed_state


def evidence_collector_node(state: AuditState) -> AuditState:
    """Run the evidence collector node with timeout handling."""
    return _run_with_timeout("evidence_collector", collect_evidence, state)


def policy_checker_node(state: AuditState) -> AuditState:
    """Run the policy checker node with timeout handling."""
    return _run_with_timeout("policy_checker", check_policies, state)


def risk_scorer_node(state: AuditState) -> AuditState:
    """Run the risk scorer node with timeout handling."""
    return _run_with_timeout("risk_scorer", score_risks, state)


def report_writer_node(state: AuditState) -> AuditState:
    """Run the report writer node with timeout handling."""
    return _run_with_timeout("report_writer", write_report, state)


def error_handler(state: AuditState) -> AuditState:
    """Handle graph errors and return a terminal failed audit state."""
    logger.error(
        "Error handler terminating audit %s after agent %s with errors: %s",
        state.get("audit_id"),
        state.get("current_agent"),
        state.get("errors", []),
    )
    updated_state: AuditState = dict(state)
    updated_state["current_agent"] = "error_handler"
    updated_state["status"] = "failed"
    return updated_state


def _route_or_error(next_node: str) -> Callable[[AuditState], str]:
    """Build a conditional router that sends error states to the error handler."""

    def route(state: AuditState) -> str:
        """Route to the next node or error handler based on state status."""
        if state.get("status") == ERROR_STATUS:
            logger.info("Routing audit %s to error_handler", state.get("audit_id"))
            return "error_handler"
        logger.info("Routing audit %s to %s", state.get("audit_id"), next_node)
        return next_node

    return route


def _route_to_end_or_error(state: AuditState) -> str:
    """Route report writer output to END unless an error occurred."""
    if state.get("status") == ERROR_STATUS:
        logger.info("Routing audit %s to error_handler", state.get("audit_id"))
        return "error_handler"
    logger.info("Routing audit %s to END", state.get("audit_id"))
    return "end"


def build_audit_graph() -> object:
    """Build and compile the LangGraph audit workflow with MemorySaver persistence."""
    logger.info("Building audit LangGraph workflow.")
    graph = StateGraph(AuditState)
    graph.add_node("evidence_collector", evidence_collector_node)
    graph.add_node("policy_checker", policy_checker_node)
    graph.add_node("risk_scorer", risk_scorer_node)
    graph.add_node("report_writer", report_writer_node)
    graph.add_node("error_handler", error_handler)

    graph.add_edge(START, "evidence_collector")
    graph.add_conditional_edges(
        "evidence_collector",
        _route_or_error("policy_checker"),
        {"policy_checker": "policy_checker", "error_handler": "error_handler"},
    )
    graph.add_conditional_edges(
        "policy_checker",
        _route_or_error("risk_scorer"),
        {"risk_scorer": "risk_scorer", "error_handler": "error_handler"},
    )
    graph.add_conditional_edges(
        "risk_scorer",
        _route_or_error("report_writer"),
        {"report_writer": "report_writer", "error_handler": "error_handler"},
    )
    graph.add_conditional_edges(
        "report_writer",
        _route_to_end_or_error,
        {"end": END, "error_handler": "error_handler"},
    )
    graph.add_edge("error_handler", END)

    return graph.compile(checkpointer=MemorySaver())


compiled_audit_graph = build_audit_graph()

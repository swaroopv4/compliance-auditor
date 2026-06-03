"""Policy checking agent for framework-specific compliance rules."""

from __future__ import annotations

import json
from uuid import uuid4

from schemas.agent_state import AuditState
from schemas.tool_schemas import AuditFinding
from tools.iam_tools import check_iam_policies, find_overprivileged_accounts
from utils.logging_utils import get_logger, log_timing

try:
    from langchain_core.messages import ToolMessage
    from langchain_google_vertexai import ChatVertexAI
except ImportError:  # pragma: no cover - exercised only when dependencies are absent.
    ToolMessage = None  # type: ignore[assignment]
    ChatVertexAI = None  # type: ignore[assignment]

try:
    from config.settings import get_settings
except ImportError:  # pragma: no cover - exercised only before project dependencies are installed.
    get_settings = None  # type: ignore[assignment]

logger = get_logger(__name__)


class PolicyCheckerAgent:
    """Evaluates collected evidence against SOC2, HIPAA, and GDPR policies."""

    def check(self, state: AuditState) -> AuditState:
        """Analyze audit evidence and update the state with policy violations."""
        return check_policies(state)


def build_policy_checker_agent() -> PolicyCheckerAgent:
    """Create a policy checker agent instance."""
    return PolicyCheckerAgent()


def _append_error(state: AuditState, message: str) -> None:
    """Append an error message to the mutable audit state."""
    state["errors"] = [*state.get("errors", []), message]


def _build_vertex_llm() -> object | None:
    """Create a Gemini chat model using Vertex AI settings."""
    try:
        if ChatVertexAI is None:
            logger.warning("langchain-google-vertexai is not installed; skipping Gemini policy analysis.")
            return None
        if get_settings is None:
            logger.warning("pydantic-settings is not installed; skipping Gemini policy analysis.")
            return None

        settings = get_settings()
        return ChatVertexAI(
            model_name=settings.vertex_ai_model,
            project=settings.gcp_project_id,
            location=settings.gcp_region,
            temperature=0,
        )
    except Exception:  # noqa: BLE001 - agents must gracefully handle missing credentials/config.
        logger.exception("Failed to initialize Vertex AI Gemini model for policy checking.")
        return None


def _heuristic_findings(state: AuditState) -> list[dict[str, object]]:
    """Create deterministic policy findings from collected evidence when Gemini is unavailable."""
    findings: list[dict[str, object]] = []
    frameworks = state.get("frameworks", ["SOC2", "HIPAA", "GDPR"])
    evidence = state.get("evidence", {})

    for violation in evidence.get("overprivileged_accounts", []):
        finding = AuditFinding(
            finding_id=f"iam-overprivileged-{uuid4().hex[:8]}",
            framework=", ".join(frameworks),
            control="Least privilege access",
            title="Service account has project Owner or Editor role",
            description="A service account has a broad project-level role that can exceed least privilege requirements.",
            resource=str(violation.get("account")),
            evidence=violation,
            recommendation="Replace Owner or Editor with narrowly scoped predefined or custom roles.",
        )
        findings.append(finding.model_dump())

    for violation in evidence.get("public_access", []):
        finding = AuditFinding(
            finding_id=f"iam-public-access-{uuid4().hex[:8]}",
            framework=", ".join(frameworks),
            control="Access restriction",
            title="Project IAM policy grants public access",
            description="An IAM binding grants access to allUsers or allAuthenticatedUsers.",
            resource=str(violation.get("resource")),
            evidence=violation,
            recommendation="Remove public members from IAM bindings unless explicitly approved and documented.",
        )
        findings.append(finding.model_dump())

    for event in evidence.get("suspicious_activity", []):
        finding = AuditFinding(
            finding_id=f"log-suspicious-{uuid4().hex[:8]}",
            framework=", ".join(frameworks),
            control="Security monitoring",
            title="Suspicious activity detected in audit logs",
            description=str(event.get("description", "Security-relevant anomalous activity was detected.")),
            resource=event.get("resource_name"),
            evidence=event,
            recommendation="Investigate the event, validate authorization, and document remediation actions.",
        )
        findings.append(finding.model_dump())

    return findings


def _run_tool_calls(response: object) -> list[dict[str, object]]:
    """Execute Gemini-requested tool calls for IAM policy analysis."""
    tool_outputs: list[dict[str, object]] = []
    tool_map = {
        "check_iam_policies": check_iam_policies,
        "find_overprivileged_accounts": find_overprivileged_accounts,
    }
    for tool_call in getattr(response, "tool_calls", []) or []:
        name = tool_call.get("name")
        args = tool_call.get("args", {})
        tool = tool_map.get(name)
        if tool is None:
            continue

        try:
            result = tool(**args)
            tool_outputs.append({"name": name, "args": args, "result": result, "id": tool_call.get("id")})
            logger.info("Executed Gemini tool call %s", name)
        except Exception as exc:  # noqa: BLE001 - tool execution should not stop policy analysis.
            logger.exception("Failed to execute Gemini tool call %s", name)
            tool_outputs.append({"name": name, "args": args, "error": str(exc), "id": tool_call.get("id")})
    return tool_outputs


def _gemini_findings(state: AuditState) -> list[dict[str, object]]:
    """Use Gemini via Vertex AI with tool calling to analyze compliance evidence."""
    llm = _build_vertex_llm()
    if llm is None:
        return []

    try:
        prompt = (
            "You are a cloud compliance auditor. Analyze this GCP evidence against "
            f"{', '.join(state.get('frameworks', []))}. Identify concrete policy violations. "
            "Use available IAM tools when you need fresh IAM policy details. Return concise JSON findings.\n\n"
            f"Project ID: {state['project_id']}\n"
            f"Evidence: {json.dumps(state.get('evidence', {}), default=str)}"
        )
        llm_with_tools = llm.bind_tools([check_iam_policies, find_overprivileged_accounts])
        response = llm_with_tools.invoke(prompt)
        tool_outputs = _run_tool_calls(response)

        if tool_outputs and ToolMessage is not None:
            messages: list[object] = [response]
            for output in tool_outputs:
                messages.append(
                    ToolMessage(
                        content=json.dumps(output.get("result", output), default=str),
                        tool_call_id=str(output.get("id") or output.get("name")),
                    )
                )
            final_response = llm_with_tools.invoke(messages)
        else:
            final_response = response

        finding = AuditFinding(
            finding_id=f"gemini-policy-{uuid4().hex[:8]}",
            framework=", ".join(state.get("frameworks", [])),
            control="AI policy analysis",
            title="Gemini compliance analysis",
            description=str(getattr(final_response, "content", final_response)),
            resource=f"projects/{state['project_id']}",
            evidence={"tool_outputs": tool_outputs},
            recommendation="Review the Gemini-generated analysis and map each item to remediation tickets.",
        )
        return [finding.model_dump()]
    except Exception:  # noqa: BLE001 - Gemini should be optional during local development.
        logger.exception("Gemini policy analysis failed; falling back to heuristic findings.")
        return []


@log_timing
def check_policies(state: AuditState) -> AuditState:
    """Analyze collected evidence against requested compliance frameworks."""
    logger.info("Checking compliance policies for audit %s", state.get("audit_id"))
    updated_state: AuditState = dict(state)
    updated_state["current_agent"] = "policy_checker"
    updated_state["status"] = "checking_policies"

    try:
        gemini_findings = _gemini_findings(updated_state)
        heuristic_findings = _heuristic_findings(updated_state)
        findings = gemini_findings or heuristic_findings
        updated_state["policy_violations"] = findings
        updated_state["status"] = "policies_checked"
        logger.info("Policy checker produced %s findings", len(findings))
    except Exception as exc:  # noqa: BLE001 - agents should preserve graph state on failures.
        logger.exception("Policy checking failed for audit %s", state.get("audit_id"))
        _append_error(updated_state, f"policy_checker: {exc}")
        updated_state["status"] = "policy_check_failed"

    return updated_state

"""Run the full audit pipeline locally with mocked GCP responses."""

from __future__ import annotations

import argparse
import json
from typing import Any

from agents import evidence_collector
from graph import runner
from graph.runner import run_audit
from tools import firestore_tools


def _mock_gcp_tools(monkeypatch_target: object | None = None) -> None:
    """Patch GCP-dependent functions with deterministic local responses."""

    def mock_check_iam_policies(project_id: str) -> dict[str, Any]:
        """Return a mock project IAM policy."""
        return {
            "project_id": project_id,
            "resource_name": f"projects/{project_id}",
            "bindings": [
                {"role": "roles/editor", "members": ["serviceAccount:worker@example.iam.gserviceaccount.com"]},
                {"role": "roles/viewer", "members": ["allAuthenticatedUsers"]},
            ],
            "status": "mocked",
        }

    def mock_find_overprivileged_accounts(project_id: str) -> list[dict[str, Any]]:
        """Return a mock overprivileged service account."""
        return [
            {
                "project_id": project_id,
                "account": "serviceAccount:worker@example.iam.gserviceaccount.com",
                "role": "roles/editor",
                "violation": "service_account_overprivileged",
                "severity": "High",
            }
        ]

    def mock_check_public_access(project_id: str) -> list[dict[str, Any]]:
        """Return a mock public access finding."""
        return [
            {
                "project_id": project_id,
                "resource": f"projects/{project_id}",
                "member": "allAuthenticatedUsers",
                "role": "roles/viewer",
                "violation": "public_access",
                "severity": "High",
            }
        ]

    def mock_get_audit_logs(project_id: str, hours: int = 24) -> list[dict[str, Any]]:
        """Return a mock audit log entry."""
        return [
            {
                "log_name": "cloudaudit.googleapis.com/activity",
                "timestamp": "2026-06-03T23:15:00+00:00",
                "severity": "NOTICE",
                "principal_email": "admin@example.com",
                "method_name": "SetIamPolicy",
                "resource_name": f"projects/{project_id}",
                "message": "Mock permission change",
                "payload": {},
            }
        ]

    def mock_save_agent_state(audit_id: str, state: dict[str, Any]) -> bool:
        """Pretend to persist audit state locally."""
        return True

    evidence_collector.check_iam_policies = mock_check_iam_policies
    evidence_collector.find_overprivileged_accounts = mock_find_overprivileged_accounts
    evidence_collector.check_public_access = mock_check_public_access
    evidence_collector.get_audit_logs = mock_get_audit_logs
    firestore_tools.save_agent_state = mock_save_agent_state
    runner.save_agent_state = mock_save_agent_state


def parse_args() -> argparse.Namespace:
    """Parse command-line arguments for the local test runner."""
    parser = argparse.ArgumentParser(description="Run the compliance auditor locally with mocked GCP responses.")
    parser.add_argument("--project-id", required=True, help="GCP project ID to include in the mock audit.")
    parser.add_argument(
        "--frameworks",
        nargs="+",
        default=["SOC2", "HIPAA", "GDPR"],
        help="Compliance frameworks to evaluate.",
    )
    return parser.parse_args()


def main() -> None:
    """Run the local mocked audit pipeline and print the final state."""
    args = parse_args()
    _mock_gcp_tools()
    final_state = run_audit(project_id=args.project_id, frameworks=args.frameworks)
    print(json.dumps(final_state, indent=2, default=str))


if __name__ == "__main__":
    main()

"""IAM evidence collection tools for GCP audits."""

from __future__ import annotations

from typing import Any

try:
    from google.auth.exceptions import DefaultCredentialsError
except ImportError:  # pragma: no cover - exercised only when dependencies are absent.
    class DefaultCredentialsError(Exception):
        """Fallback credentials error used when google-auth is unavailable."""

try:
    from google.cloud import resourcemanager_v3
    from google.iam.v1 import iam_policy_pb2
except ImportError:  # pragma: no cover - exercised only when dependencies are absent.
    resourcemanager_v3 = None  # type: ignore[assignment]
    iam_policy_pb2 = None  # type: ignore[assignment]

from schemas.tool_schemas import IamBinding, IamPolicyResult
from utils.logging_utils import get_logger, log_timing

logger = get_logger(__name__)


OWNER_EDITOR_ROLES = {"roles/owner", "roles/editor"}
PUBLIC_MEMBERS = {"allUsers", "allAuthenticatedUsers"}


def _mock_policy(project_id: str, reason: str) -> dict[str, Any]:
    """Return a structured mock IAM policy response when live GCP access is unavailable."""
    logger.warning("Returning mock IAM policy for project %s: %s", project_id, reason)
    result = IamPolicyResult(
        project_id=project_id,
        resource_name=f"projects/{project_id}",
        bindings=[],
        status="mocked",
        error=reason,
    )
    return result.model_dump()


def _binding_to_dict(binding: Any) -> dict[str, Any]:
    """Convert a GCP IAM binding object into a serializable dictionary."""
    return IamBinding(role=str(binding.role), members=list(binding.members)).model_dump()


def list_iam_policies(project_id: str) -> dict[str, Any]:
    """Return a placeholder IAM policy response for the requested project."""
    return check_iam_policies(project_id)


@log_timing
def check_iam_policies(project_id: str) -> dict[str, Any]:
    """List the project-level IAM policy for a GCP project as a structured dictionary."""
    logger.info("Checking IAM policies for project %s", project_id)
    try:
        if resourcemanager_v3 is None or iam_policy_pb2 is None:
            return _mock_policy(project_id, "google-cloud-resource-manager is not installed.")

        client = resourcemanager_v3.ProjectsClient()
        request = iam_policy_pb2.GetIamPolicyRequest(resource=f"projects/{project_id}")
        policy = client.get_iam_policy(request=request)
        result = IamPolicyResult(
            project_id=project_id,
            resource_name=f"projects/{project_id}",
            bindings=[_binding_to_dict(binding) for binding in policy.bindings],
            etag=policy.etag.decode("utf-8", errors="ignore") if policy.etag else None,
            status="success",
        )
        logger.info("Collected %s IAM bindings for project %s", len(result.bindings), project_id)
        return result.model_dump()
    except DefaultCredentialsError as exc:
        logger.exception("GCP credentials are unavailable for IAM policy collection.")
        return _mock_policy(project_id, f"Credentials unavailable: {exc}")
    except Exception as exc:  # noqa: BLE001 - tools must catch and log all GCP client failures.
        logger.exception("Failed to check IAM policies for project %s", project_id)
        return _mock_policy(project_id, str(exc))


@log_timing
def find_overprivileged_accounts(project_id: str) -> list[dict[str, Any]]:
    """Find service accounts granted project Owner or Editor roles."""
    logger.info("Finding overprivileged service accounts for project %s", project_id)
    try:
        policy = check_iam_policies(project_id)
        violations: list[dict[str, Any]] = []
        for binding in policy.get("bindings", []):
            role = binding.get("role", "")
            if role not in OWNER_EDITOR_ROLES:
                continue

            for member in binding.get("members", []):
                if str(member).startswith("serviceAccount:"):
                    violations.append(
                        {
                            "project_id": project_id,
                            "account": member,
                            "role": role,
                            "violation": "service_account_overprivileged",
                            "severity": "High" if role == "roles/editor" else "Critical",
                        }
                    )

        logger.info("Found %s overprivileged service accounts in project %s", len(violations), project_id)
        return violations
    except Exception:  # noqa: BLE001 - tools must catch and log all exceptions.
        logger.exception("Failed to find overprivileged service accounts for project %s", project_id)
        return []


@log_timing
def check_public_access(project_id: str) -> list[dict[str, Any]]:
    """Find IAM bindings that grant access to all users or all authenticated users."""
    logger.info("Checking public IAM access for project %s", project_id)
    try:
        policy = check_iam_policies(project_id)
        public_bindings: list[dict[str, Any]] = []
        for binding in policy.get("bindings", []):
            role = binding.get("role", "")
            public_members = [member for member in binding.get("members", []) if member in PUBLIC_MEMBERS]
            for member in public_members:
                public_bindings.append(
                    {
                        "project_id": project_id,
                        "resource": policy.get("resource_name", f"projects/{project_id}"),
                        "member": member,
                        "role": role,
                        "violation": "public_access",
                        "severity": "Critical" if member == "allUsers" else "High",
                    }
                )

        logger.info("Found %s public IAM bindings in project %s", len(public_bindings), project_id)
        return public_bindings
    except Exception:  # noqa: BLE001 - tools must catch and log all exceptions.
        logger.exception("Failed to check public access for project %s", project_id)
        return []

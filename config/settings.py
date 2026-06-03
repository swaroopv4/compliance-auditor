"""Application settings loaded from environment variables."""

from __future__ import annotations

import os
from functools import lru_cache

from pydantic import Field, ValidationError, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

try:
    from google.cloud import secretmanager
except ImportError:  # pragma: no cover - used only before production dependencies are installed.
    secretmanager = None  # type: ignore[assignment]


SECRET_ENV_MAPPING: dict[str, str] = {
    "LANGCHAIN_API_KEY": "langchain-api-key",
}


class Settings(BaseSettings):
    """Runtime configuration for the Autonomous Compliance Auditor."""

    # GCP and Vertex AI configuration.
    gcp_project_id: str = Field(..., alias="GCP_PROJECT_ID")
    gcp_region: str = Field(..., alias="GCP_REGION")
    google_application_credentials: str = Field(..., alias="GOOGLE_APPLICATION_CREDENTIALS")
    vertex_ai_model: str = Field(..., alias="VERTEX_AI_MODEL")

    # LangSmith tracing configuration.
    langchain_api_key: str = Field(..., alias="LANGCHAIN_API_KEY")
    langchain_tracing_v2: bool = Field(..., alias="LANGCHAIN_TRACING_V2")
    langchain_project: str = Field(..., alias="LANGCHAIN_PROJECT")

    # Application environment configuration.
    environment: str = Field(..., alias="ENVIRONMENT")

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    @field_validator(
        "gcp_project_id",
        "gcp_region",
        "google_application_credentials",
        "vertex_ai_model",
        "langchain_api_key",
        "langchain_project",
        "environment",
    )
    @classmethod
    def validate_required_string(cls, value: str, info: object) -> str:
        """Raise a clear error when a required string setting is empty."""
        if not value or not value.strip():
            field_name = getattr(info, "field_name", "unknown")
            raise ValueError(f"{field_name} must be provided and cannot be empty.")
        return value


def _read_secret(project_id: str, secret_id: str) -> str | None:
    """Read one Secret Manager secret value, returning None when unavailable."""
    if secretmanager is None:
        return None

    try:
        client = secretmanager.SecretManagerServiceClient()
        name = f"projects/{project_id}/secrets/{secret_id}/versions/latest"
        response = client.access_secret_version(request={"name": name})
        return response.payload.data.decode("utf-8")
    except Exception:
        return None


def _load_secret_env_overrides() -> None:
    """Load production secrets from Secret Manager before pydantic reads settings."""
    project_id = os.getenv("GCP_PROJECT_ID")
    environment = os.getenv("ENVIRONMENT", "development")
    if not project_id or environment != "production":
        return

    for env_name, secret_id in SECRET_ENV_MAPPING.items():
        secret_value = _read_secret(project_id, secret_id)
        if secret_value:
            os.environ[env_name] = secret_value


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached Settings instance, converting validation errors into clear runtime errors."""
    try:
        _load_secret_env_overrides()
        return Settings()
    except ValidationError as exc:
        missing_fields: list[str] = []
        for error in exc.errors():
            location = ".".join(str(part) for part in error.get("loc", ()))
            message = error.get("msg", "Invalid value")
            missing_fields.append(f"{location}: {message}")

        detail = "; ".join(missing_fields)
        raise RuntimeError(f"Invalid application configuration: {detail}") from exc

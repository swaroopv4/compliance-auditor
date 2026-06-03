"""Logging helpers for local and production audit execution."""

from __future__ import annotations

import logging
import os
import time
from contextlib import contextmanager
from contextvars import ContextVar
from functools import wraps
from typing import Any, Callable, Iterator, TypeVar, cast

try:
    from google.cloud import logging as cloud_logging
except ImportError:  # pragma: no cover - used only before production dependencies are installed.
    cloud_logging = None  # type: ignore[assignment]

F = TypeVar("F", bound=Callable[..., Any])

_audit_id_context: ContextVar[str] = ContextVar("audit_id", default="-")
_logging_configured = False


class AuditContextFilter(logging.Filter):
    """Inject the active audit ID into every log record."""

    def filter(self, record: logging.LogRecord) -> bool:
        """Attach audit_id to a log record and allow it to be emitted."""
        record.audit_id = _audit_id_context.get()
        return True


def configure_logging(environment: str | None = None) -> None:
    """Configure standard logging locally and Google Cloud Logging in production."""
    global _logging_configured
    if _logging_configured:
        return

    resolved_environment = environment or os.getenv("ENVIRONMENT", "development")
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.INFO)
    root_logger.addFilter(AuditContextFilter())

    if resolved_environment == "production" and cloud_logging is not None:
        try:
            cloud_logging.Client().setup_logging(log_level=logging.INFO)
        except Exception:  # noqa: BLE001 - logging setup should never prevent app startup.
            logging.basicConfig(
                level=logging.INFO,
                format="%(asctime)s %(levelname)s audit_id=%(audit_id)s %(name)s - %(message)s",
            )
            root_logger.exception("Failed to configure Google Cloud Logging; using standard logging.")
    else:
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s %(levelname)s audit_id=%(audit_id)s %(name)s - %(message)s",
        )

    for handler in root_logger.handlers:
        handler.addFilter(AuditContextFilter())

    _logging_configured = True


def get_logger(name: str) -> logging.Logger:
    """Return a logger after ensuring logging is configured."""
    configure_logging()
    logger = logging.getLogger(name)
    logger.addFilter(AuditContextFilter())
    return logger


@contextmanager
def audit_log_context(audit_id: str | None) -> Iterator[None]:
    """Temporarily attach an audit ID to all log records in the current context."""
    token = _audit_id_context.set(audit_id or "-")
    try:
        yield
    finally:
        _audit_id_context.reset(token)


def _extract_audit_id(args: tuple[Any, ...], kwargs: dict[str, Any]) -> str | None:
    """Extract an audit ID from function arguments when one is available."""
    if "audit_id" in kwargs:
        return str(kwargs["audit_id"])

    for value in args:
        if isinstance(value, dict) and value.get("audit_id"):
            return str(value["audit_id"])
    return None


def log_timing(function: F) -> F:
    """Log start, finish, duration, and failures for an agent or tool function."""

    @wraps(function)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        """Wrap a function call with timing logs."""
        logger = get_logger(function.__module__)
        audit_id = _extract_audit_id(args, kwargs)
        with audit_log_context(audit_id or _audit_id_context.get()):
            start_time = time.perf_counter()
            logger.info("Starting %s", function.__name__)
            try:
                result = function(*args, **kwargs)
                elapsed_ms = (time.perf_counter() - start_time) * 1000
                logger.info("Completed %s in %.2f ms", function.__name__, elapsed_ms)
                return result
            except Exception:
                elapsed_ms = (time.perf_counter() - start_time) * 1000
                logger.exception("Failed %s after %.2f ms", function.__name__, elapsed_ms)
                raise

    return cast(F, wrapper)

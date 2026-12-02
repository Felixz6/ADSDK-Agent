"""Protocol models, exception classification, and status formatting for FridaSession."""

from __future__ import annotations

import importlib
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Protocol


class FridaSessionState(str, Enum):
    CREATED = "created"
    STARTING = "starting"
    WAITING_READY = "waiting_ready"
    READY = "ready"
    COLLECTING = "collecting"
    STOPPING = "stopping"
    STOPPED = "stopped"
    FAILED = "failed"


class FridaSessionError(RuntimeError):
    """Lifecycle failure with a stable, report-safe error code."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


def _classify_frida_exception(exc: BaseException, fallback: str) -> str:
    text = str(exc).casefold()
    if any(
        marker in text
        for marker in (
            "need gadget",
            "frida gadget",
            "server is not running",
            "unable to connect to remote frida-server",
            "connection refused",
            "connection closed",
        )
    ):
        return "frida_server_unavailable"
    if "version" in text and any(
        marker in text for marker in ("mismatch", "incompatible", "different", "protocol")
    ):
        return "frida_version_mismatch"
    if any(
        marker in text
        for marker in (
            "device not found",
            "unable to find device",
            "device is gone",
            "no such device",
        )
    ):
        return "frida_device_not_found"
    return fallback


class FridaAdapter(Protocol):
    def get_device(self, serial: str, timeout_seconds: float) -> Any: ...


class PythonFridaAdapter:
    """Lazy adapter around the optional ``frida`` Python package."""

    def get_device(self, serial: str, timeout_seconds: float) -> Any:
        frida = importlib.import_module("frida")
        manager = frida.get_device_manager()
        timeout_ms = max(0, int(timeout_seconds * 1000))
        return manager.get_device(serial, timeout=timeout_ms)


def _safe_datetime(value: str) -> datetime:
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def normalize_frida_crash(crash: Any) -> dict[str, Any] | None:
    if crash is None:
        return None
    if isinstance(crash, dict):
        return dict(crash)
    for method_name in ("model_dump", "to_dict"):
        method = getattr(crash, method_name, None)
        if callable(method):
            try:
                value = method()
            except Exception:
                continue
            if isinstance(value, dict):
                return dict(value)
    value: dict[str, Any] = {}
    for name in ("summary", "report", "description", "message", "parameters"):
        item = getattr(crash, name, None)
        if item is not None:
            value[name] = item
    return value or {"summary": str(crash)}


def build_session_status(session: Any) -> dict[str, Any]:
    return {
        "run_id": session.run_id,
        "session_id": session.session_id,
        "state": session.state.value,
        "package_name": session.package_name,
        "device": session.device.to_public_dict(),
        "pid": session.pid,
        "error_code": session.error_code,
        "error": session.error_message,
        "detached_reason": session.detached_reason,
        "crash": session.crash,
        "post_resume_survival_ms": session.post_resume_survival_ms,
        "attach_started_at": (
            session.attach_started_at.astimezone(UTC).isoformat()
            if session.attach_started_at is not None
            else None
        ),
        "attach_completed_at": (
            session.attach_completed_at.astimezone(UTC).isoformat()
            if session.attach_completed_at is not None
            else None
        ),
        "event_log_path": session.event_log_path.name,
        "valid_event_count": len(session._writer.valid_events),
        "protocol_error_count": len(session._writer.protocol_errors),
        "installed_hooks": list(session.installed_hooks),
        "failed_hooks": list(session.failed_hooks),
        "timestamps": session.timestamps,
    }


__all__ = [
    "FridaAdapter",
    "FridaSessionError",
    "FridaSessionState",
    "PythonFridaAdapter",
    "_classify_frida_exception",
    "_safe_datetime",
    "build_session_status",
    "normalize_frida_crash",
]

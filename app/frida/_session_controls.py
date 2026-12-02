"""Script-source framing, incoming message dispatch, and control-event emission for FridaSession."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from ._session_protocol import FridaSessionError, FridaSessionState, _safe_datetime
from .frida_events import (
    FridaControlEvent,
    FridaEventValidationError,
    FridaStructuredEvent,
    safe_message_type,
    unwrap_frida_message,
)


def build_script_source(
    script_path: Path,
    *,
    run_id: str,
    session_id: str,
    package_name: str,
) -> str:
    if not script_path.is_file():
        raise FridaSessionError("hook_load_failed", "Frida script is missing")
    try:
        source = script_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise FridaSessionError(
            "hook_load_failed",
            "Frida script could not be read",
        ) from exc

    context = json.dumps(
        {
            "protocol_version": "1.0",
            "schema_version": "1.0",
            "run_id": run_id,
            "session_id": session_id,
            "process_name": package_name,
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return f"globalThis.__ADSDK_CONTEXT__ = Object.freeze({context});\n" + source


def handle_frida_message(session: Any, message: Any, _data: Any) -> None:
    message_type = safe_message_type(message.get("type")) if isinstance(message, dict) else None
    try:
        model = unwrap_frida_message(
            message,
            run_id=session.run_id,
            session_id=session.session_id,
            redactor=session._redactor,
        )
    except FridaEventValidationError as exc:
        session._record_protocol_error(
            exc.code,
            message_type=message_type,
        )
        return

    if session.pid is not None and model.pid not in {0, session.pid}:
        session._record_protocol_error(
            "pid_mismatch",
            message_type=model.type,
        )
        return

    if isinstance(model, FridaStructuredEvent):
        if session._ready_control is None:
            session._record_protocol_error(
                "event_before_ready",
                message_type=model.type,
            )
            return
        session._writer.append(model)
        return

    if model.event == "hook_ready":
        with session._lock:
            if session.state not in {
                FridaSessionState.STARTING,
                FridaSessionState.WAITING_READY,
            }:
                session._record_protocol_error(
                    "unexpected_hook_ready",
                    message_type=model.type,
                )
                return
            session._writer.append(model)
            session._ready_control = model
            session._device_ready_monotonic_ms = model.monotonic_ms
            ready_mark = session.timeline.mark_hook_ready()
            session._host_ready_monotonic_ms = ready_mark.monotonic_ms
            session.ready_at = _safe_datetime(model.timestamp_utc)
            session.installed_hooks = list(model.installed_hooks)
            session.failed_hooks = list(model.failed_hooks)
            session.state = FridaSessionState.READY
            session._ready_signal.set()
        return

    if model.event == "hook_status":
        session._writer.append(model)
        session.installed_hooks = list(model.installed_hooks)
        session.failed_hooks = list(model.failed_hooks)
        return

    if model.event == "consent_granted":
        if session._existing_control("consent_granted") is not None:
            session._record_protocol_error(
                "duplicate_consent_control",
                message_type=model.type,
            )
            session._consent_signal.set()
            return
        session._writer.append(model)
        if session.timeline.collection_started_at is not None:
            session.timeline.mark_consent()
        session._consent_signal.set()
        return

    if model.event == "collection_started":
        if session._existing_control("collection_started") is not None:
            session._record_protocol_error(
                "duplicate_collection_control",
                message_type=model.type,
            )
            session._collection_signal.set()
            return
        session._writer.append(model)
        if session.timeline.collection_started_at is None:
            session.timeline.mark_collection_started()
        session._collection_signal.set()
        return

    session._writer.append(model)


def estimated_device_monotonic_ms(session: Any) -> float:
    if session._device_ready_monotonic_ms is None or session._host_ready_monotonic_ms is None:
        raise FridaSessionError(
            "frida_protocol_error",
            "Device monotonic baseline is unavailable",
        )
    host_now_ms = float(session.clock.monotonic()) * 1000.0
    return session._device_ready_monotonic_ms + host_now_ms - session._host_ready_monotonic_ms


def emit_collection_started(session: Any) -> FridaControlEvent:
    """Persist the collection baseline in the same device-time stream."""

    existing = session._existing_control("collection_started")
    if existing is not None:
        return existing
    if (
        session.state
        not in {
            FridaSessionState.READY,
            FridaSessionState.COLLECTING,
        }
        or session.pid is None
    ):
        raise FridaSessionError(
            "frida_protocol_error",
            "Collection-start control requires hook_ready",
        )

    mark = session.timeline.collection_started_at or session.timeline.mark_collection_started()

    exports = getattr(session._script, "exports_sync", None)
    if exports is not None:
        method = getattr(exports, "emit_collection_started", None)
        if method is None:
            method = getattr(exports, "emitCollectionStarted", None)
        if callable(method):
            try:
                method("frida_session")
                if session._collection_signal.wait(0.25):
                    existing = session._existing_control("collection_started")
                    if existing is not None:
                        return existing
            except Exception:
                pass

    payload = {
        "protocol_version": "1.0",
        "schema_version": "1.0",
        "type": "control",
        "event": "collection_started",
        "event_id": str(uuid.uuid4()),
        "run_id": session.run_id,
        "session_id": session.session_id,
        "timestamp_utc": mark.to_dict()["timestamp_utc"],
        "monotonic_ms": session._estimated_device_monotonic_ms(),
        "pid": session.pid,
        "source": "frida_session",
        "metadata": {
            "monotonic_source": "hook_ready_offset",
        },
    }
    model = session._writer.append(payload)
    assert isinstance(model, FridaControlEvent)
    return model


def emit_consent(
    session: Any,
    *,
    source: str = "configured_delay",
) -> FridaControlEvent:
    """Emit the one consent boundary in the device-monotonic event stream."""

    if session.state is not FridaSessionState.COLLECTING or session.pid is None:
        raise FridaSessionError(
            "frida_protocol_error",
            "Consent requires an active collection",
        )
    existing = session._existing_control("consent_granted")
    if existing is not None:
        return existing

    # If the script exposes an RPC control method, it stamps the event on
    # the device.  The fallback maps the ready device timestamp through
    # host monotonic elapsed time and remains immune to wall-clock jumps.
    rpc_emitted = False
    exports = getattr(session._script, "exports_sync", None)
    if exports is not None:
        method = getattr(exports, "emit_consent", None)
        if method is None:
            method = getattr(exports, "emitConsent", None)
        if callable(method):
            try:
                method(source)
                rpc_emitted = session._consent_signal.wait(0.25)
            except Exception:
                rpc_emitted = False

    if rpc_emitted:
        existing = session._existing_control("consent_granted")
        if existing is not None:
            return existing

    mark = session.timeline.mark_consent()
    payload = {
        "protocol_version": "1.0",
        "schema_version": "1.0",
        "type": "control",
        "event": "consent_granted",
        "event_id": str(uuid.uuid4()),
        "run_id": session.run_id,
        "session_id": session.session_id,
        "timestamp_utc": mark.to_dict()["timestamp_utc"],
        "monotonic_ms": session._estimated_device_monotonic_ms(),
        "pid": session.pid,
        "source": source,
        "metadata": {
            "monotonic_source": "hook_ready_offset",
        },
    }
    model = session._writer.append(payload)
    assert isinstance(model, FridaControlEvent)
    session._consent_signal.set()
    return model


def emit_control_event(session: Any, event: dict[str, Any]) -> FridaControlEvent:
    """Route coordinator controls through the session time authority."""

    name = event.get("event")
    if name == "collection_started":
        return emit_collection_started(session)
    if name == "consent_granted":
        source = event.get("source")
        return emit_consent(
            session,
            source=(
                source.strip() if isinstance(source, str) and source.strip() else "configured_delay"
            ),
        )
    raise FridaSessionError(
        "frida_protocol_error",
        "Unsupported lifecycle control event",
    )


__all__ = [
    "build_script_source",
    "emit_collection_started",
    "emit_consent",
    "emit_control_event",
    "estimated_device_monotonic_ms",
    "handle_frida_message",
]

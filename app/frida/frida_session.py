"""Run-bound Frida Python-API session with an explicit ready handshake."""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, ClassVar

from app.core.device import DeviceContext
from app.core.redaction import Redactor
from app.orchestration.timeline_rules import (
    DynamicTimeline,
    EvidenceTimestamp,
    SystemTimelineClock,
    TimelineClock,
)
from app.tools.utils import run_cmd

from ._session_controls import (
    build_script_source,
    emit_collection_started as _emit_collection_started,
    emit_consent as _emit_consent,
    emit_control_event as _emit_control_event,
    estimated_device_monotonic_ms as _estimated_device_monotonic_ms_fn,
    handle_frida_message,
)
from ._session_protocol import (
    FridaAdapter,
    FridaSessionError,
    FridaSessionState,
    PythonFridaAdapter,
    _classify_frida_exception,
    _safe_datetime,
    build_session_status,
    normalize_frida_crash,
)
from .frida_events import (
    FridaControlEvent,
    StructuredEventWriter,
)


@dataclass
class FridaSession:
    """Own one target process, script, event stream, and timing baseline."""

    is_real: ClassVar[bool] = True

    run_id: str
    device: DeviceContext
    package_name: str
    script_path: Path
    event_log_path: Path
    adapter: FridaAdapter = field(default_factory=PythonFridaAdapter, repr=False)
    clock: TimelineClock = field(default_factory=SystemTimelineClock, repr=False)
    session_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    protocol_error_path: Path | None = None
    device_timeout_seconds: float = 5.0
    stop_timeout_seconds: float = 3.0
    protocol_error_threshold: int = 10
    execution_mode: str = "spawn_suspended"
    command_runner: Callable[..., dict[str, Any]] = field(
        default=run_cmd,
        repr=False,
    )

    state: FridaSessionState = field(
        default=FridaSessionState.CREATED,
        init=False,
    )
    started_at: datetime | None = field(default=None, init=False)
    ready_at: datetime | None = field(default=None, init=False)
    stopped_at: datetime | None = field(default=None, init=False)
    error_code: str | None = field(default=None, init=False)
    error_message: str | None = field(default=None, init=False)
    pid: int | None = field(default=None, init=False)
    installed_hooks: list[str] = field(default_factory=list, init=False)
    failed_hooks: list[str] = field(default_factory=list, init=False)
    exit_code: int | None = field(default=None, init=False)
    stderr: str | None = field(default=None, init=False)
    detached_reason: str | None = field(default=None, init=False)
    crash: dict[str, Any] | None = field(default=None, init=False)
    attach_started_at: datetime | None = field(default=None, init=False)
    attach_completed_at: datetime | None = field(default=None, init=False)
    post_resume_survival_ms: int | None = field(default=None, init=False)

    def __post_init__(self) -> None:
        self.run_id = self.run_id.strip()
        self.package_name = self.package_name.strip()
        self.session_id = self.session_id.strip()
        if not self.run_id:
            raise ValueError("run_id must not be empty")
        if not self.session_id:
            raise ValueError("session_id must not be empty")
        if not self.package_name:
            raise ValueError("package_name must not be empty")
        if self.protocol_error_threshold < 1:
            raise ValueError("protocol_error_threshold must be positive")
        if self.execution_mode not in {"spawn_suspended", "attach_existing"}:
            raise ValueError("unsupported Frida execution mode")

        self.script_path = Path(self.script_path)
        self.event_log_path = Path(self.event_log_path)
        self.event_log_path.parent.mkdir(parents=True, exist_ok=True)
        self.event_log_path.touch(exist_ok=True)
        if self.protocol_error_path is None:
            self.protocol_error_path = self.event_log_path.with_name("frida.protocol-errors.jsonl")
        else:
            self.protocol_error_path = Path(self.protocol_error_path)

        self.timeline = DynamicTimeline(clock=self.clock)
        self._redactor = Redactor()
        self._writer = StructuredEventWriter(
            self.event_log_path,
            run_id=self.run_id,
            session_id=self.session_id,
            protocol_error_path=self.protocol_error_path,
            redactor=self._redactor,
        )
        self._device_handle: Any | None = None
        self._attached_session: Any | None = None
        self._script: Any | None = None
        self._ready_control: FridaControlEvent | None = None
        self._device_ready_monotonic_ms: float | None = None
        self._host_ready_monotonic_ms: float | None = None
        self._resumed = False
        self._resume_monotonic: float | None = None
        self._ready_signal = threading.Event()
        self._detached_signal = threading.Event()
        self._collection_signal = threading.Event()
        self._consent_signal = threading.Event()
        self._stop_complete = threading.Event()
        self._lock = threading.RLock()
        self._stop_attempted = False
        self._cleanup_errors: list[str] = []

    @property
    def valid_events(self) -> list[dict[str, Any]]:
        return list(self._writer.valid_events)

    @property
    def control_events(self) -> list[dict[str, Any]]:
        return list(self._writer.control_events)

    @property
    def valid_messages(self) -> list[dict[str, Any]]:
        return list(self._writer.valid_messages)

    @property
    def protocol_errors(self) -> list[dict[str, Any]]:
        return list(self._writer.protocol_errors)

    @property
    def timestamps(self) -> dict[str, Any]:
        return self.timeline.to_dict()

    @property
    def cleanup_errors(self) -> list[str]:
        return list(self._cleanup_errors)

    @property
    def protocol_degraded(self) -> bool:
        return len(self._writer.protocol_errors) >= self.protocol_error_threshold

    def _set_failure(self, code: str, message: str) -> None:
        with self._lock:
            if self.error_code is None:
                self.error_code = code
                self.error_message = message
            self.state = FridaSessionState.FAILED

    def _raise_failure(self, code: str, message: str) -> None:
        self._set_failure(code, message)
        raise FridaSessionError(code, message)

    def _record_protocol_error(
        self,
        code: str,
        *,
        message_type: str | None = None,
    ) -> None:
        self._writer.record_protocol_error(
            code,
            message_type=message_type,
        )
        if self.protocol_degraded and self.error_code is None:
            self.error_code = "frida_protocol_error"
            self.error_message = "Frida protocol error threshold reached"
            if self.state is FridaSessionState.WAITING_READY:
                self.state = FridaSessionState.FAILED
                self._ready_signal.set()

    def _script_source(self) -> str:
        try:
            return build_script_source(
                self.script_path,
                run_id=self.run_id,
                session_id=self.session_id,
                package_name=self.package_name,
            )
        except FridaSessionError as exc:
            message = str(exc).split(": ", 1)[1] if ": " in str(exc) else str(exc)
            self._set_failure(exc.code, message)
            raise

    def spawn(self) -> int:
        """Select the exact DeviceContext serial and spawn the app suspended."""

        with self._lock:
            if self.pid is not None:
                return self.pid
            if self.state is not FridaSessionState.CREATED:
                raise FridaSessionError(
                    "frida_spawn_failed",
                    "Frida session is not in created state",
                )
            self.state = FridaSessionState.STARTING
            self.started_at = self.clock.utc_now()

        try:
            handle = self.adapter.get_device(
                self.device.serial,
                self.device_timeout_seconds,
            )
        except ModuleNotFoundError as exc:
            self._set_failure(
                "frida_not_found",
                "Frida Python package is not installed",
            )
            raise FridaSessionError(
                "frida_not_found",
                "Frida Python package is not installed",
            ) from exc
        except Exception as exc:
            code = _classify_frida_exception(
                exc,
                "frida_device_not_found",
            )
            self._set_failure(
                code,
                "The selected Frida device is unavailable",
            )
            raise FridaSessionError(
                code,
                "The selected Frida device is unavailable",
            ) from exc

        selected_serial = getattr(handle, "id", None)
        if selected_serial != self.device.serial:
            self._raise_failure(
                "frida_device_not_found",
                "Frida returned a different device than DeviceContext",
            )
        self._device_handle = handle

        try:
            if self.execution_mode == "attach_existing":
                processes = handle.enumerate_processes()
                process = next(
                    (
                        item
                        for item in processes
                        if str(getattr(item, "identifier", "") or "") == self.package_name
                        or str(getattr(item, "name", "") or "") == self.package_name
                    ),
                    None,
                )
                if process is None:
                    pid_result = self.command_runner(
                        self.device.adb_command("shell", "pidof", self.package_name),
                        timeout=max(1, int(self.device_timeout_seconds)),
                    )
                    pid_text = str(pid_result.get("stdout") or "").strip()
                    first_pid = pid_text.split()[0] if pid_text else ""
                    adb_pid = int(first_pid) if first_pid.isdigit() else None
                    process = next(
                        (item for item in processes if getattr(item, "pid", None) == adb_pid),
                        None,
                    )
                if process is None:
                    self._raise_failure(
                        "package_process_not_found",
                        "Target package process is not running; launch the app normally before attach_only",
                    )
                pid = getattr(process, "pid", None)
            else:
                pid = handle.spawn([self.package_name])
        except FridaSessionError:
            raise
        except Exception as exc:
            fallback = (
                "frida_attach_failed"
                if self.execution_mode == "attach_existing"
                else "frida_spawn_failed"
            )
            code = _classify_frida_exception(exc, fallback)
            self._set_failure(
                code,
                (
                    "Frida could not enumerate the target process"
                    if self.execution_mode == "attach_existing"
                    else "Frida could not spawn the target package"
                ),
            )
            raise FridaSessionError(
                code,
                self.error_message or "Frida process selection failed",
            ) from exc
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            self._raise_failure(
                "frida_spawn_failed",
                "Frida returned an invalid spawned process id",
            )
        self.pid = pid
        return pid

    def load(self) -> None:
        """Attach to the still-suspended PID and load the hook script."""

        with self._lock:
            if self.state is FridaSessionState.WAITING_READY:
                return
            if self.state is not FridaSessionState.STARTING or self.pid is None:
                raise FridaSessionError(
                    "hook_load_failed",
                    "Frida spawn must complete before script load",
                )

        source = self._script_source()
        self.attach_started_at = self.clock.utc_now()
        try:
            attached = self._device_handle.attach(self.pid)
        except Exception as exc:
            code = _classify_frida_exception(exc, "frida_attach_failed")
            self._set_failure(code, "Frida could not attach to the spawned process")
            raise FridaSessionError(
                code,
                "Frida could not attach to the spawned process",
            ) from exc
        try:
            if hasattr(attached, "on"):
                attached.on("detached", self._on_detached)
            script = attached.create_script(source)
            script.on("message", self._on_message)
            self._attached_session = attached
            self._script = script
            script.load()
            self.attach_completed_at = self.clock.utc_now()
        except FridaSessionError:
            raise
        except Exception as exc:
            self._set_failure(
                "hook_load_failed",
                "Frida hook script could not be loaded",
            )
            raise FridaSessionError(
                "hook_load_failed",
                "Frida hook script could not be loaded",
            ) from exc

        with self._lock:
            # A fake/fast script may emit ready synchronously from load().
            if self._ready_control is None:
                self.state = FridaSessionState.WAITING_READY
            else:
                self.state = FridaSessionState.READY

    def start(self) -> FridaSession:
        """Spawn suspended and load hooks; readiness remains a separate gate."""

        if self.state in {
            FridaSessionState.WAITING_READY,
            FridaSessionState.READY,
            FridaSessionState.COLLECTING,
        }:
            return self
        try:
            self.spawn()
            self.load()
            return self
        except FridaSessionError:
            self.stop(timeout_seconds=self.stop_timeout_seconds)
            raise

    @staticmethod
    def _normalize_crash(crash: Any) -> dict[str, Any] | None:
        return normalize_frida_crash(crash)

    def _on_detached(
        self,
        reason: Any = None,
        crash: Any = None,
        *_args: Any,
        **_kwargs: Any,
    ) -> None:
        with self._lock:
            self.detached_reason = str(reason) if reason is not None else None
            self.crash = self._normalize_crash(crash)
            if self._resume_monotonic is not None:
                self.post_resume_survival_ms = max(
                    0,
                    int((float(self.clock.monotonic()) - self._resume_monotonic) * 1000),
                )
            self._detached_signal.set()
            if self.state in {
                FridaSessionState.STOPPING,
                FridaSessionState.STOPPED,
            }:
                return
            if self.detached_reason == "application-requested" and self.crash is None:
                return
            self.exit_code = getattr(
                self._attached_session,
                "returncode",
                None,
            )
            self.stderr = None
            self._set_failure(
                (
                    "process_crashed"
                    if self.crash is not None
                    else "process_exited"
                    if self._resumed
                    else "frida_process_exited"
                ),
                (
                    "Target app crashed after resume"
                    if self.crash is not None
                    else "Target app exited after resume"
                    if self._resumed
                    else "Frida session detached before collection completed"
                ),
            )
            self._ready_signal.set()

    def _on_message(self, message: Any, _data: Any) -> None:
        handle_frida_message(self, message, _data)

    def wait_ready(
        self,
        timeout_seconds: float | None = None,
        *,
        timeout: float | None = None,
    ) -> FridaControlEvent:
        if timeout is not None:
            if timeout_seconds is not None:
                raise ValueError("provide only one ready timeout")
            timeout_seconds = timeout
        if timeout_seconds is None:
            timeout_seconds = 15.0
        if timeout_seconds < 0:
            raise ValueError("timeout_seconds must be non-negative")
        if self._ready_control is not None:
            return self._ready_control
        if self.state not in {
            FridaSessionState.STARTING,
            FridaSessionState.WAITING_READY,
        }:
            code = self.error_code or "frida_process_exited"
            raise FridaSessionError(
                code,
                self.error_message or "Frida session is not waiting for ready",
            )

        signaled = self._ready_signal.wait(timeout_seconds)
        if signaled and self._ready_control is not None:
            return self._ready_control
        if self.error_code is not None:
            raise FridaSessionError(
                self.error_code,
                self.error_message or "Frida readiness failed",
            )

        self._set_failure(
            "hook_ready_timeout",
            "Hook-ready message was not received before the deadline",
        )
        self.stop(timeout_seconds=self.stop_timeout_seconds)
        raise FridaSessionError(
            "hook_ready_timeout",
            "Hook-ready message was not received before the deadline",
        )

    def resume(self) -> EvidenceTimestamp:
        """Resume only after a validated hook_ready control message."""

        with self._lock:
            if self.state is FridaSessionState.COLLECTING:
                assert self.timeline.collection_started_at is not None
                return self.timeline.collection_started_at
            if (
                self.state is not FridaSessionState.READY
                or self._ready_control is None
                or self.pid is None
            ):
                raise FridaSessionError(
                    "frida_protocol_error",
                    "App resume is forbidden before hook_ready",
                )

        # Publish the collection baseline while the spawned app is still
        # suspended.  This makes the ordering provable:
        # hook_ready -> collection_started -> resume.
        self.emit_collection_started()

        with self._lock:
            self._resumed = True
            self._resume_monotonic = float(self.clock.monotonic())

        if self.execution_mode == "spawn_suspended":
            try:
                self._device_handle.resume(self.pid)
            except Exception as exc:
                self._set_failure(
                    "frida_process_exited",
                    "Frida could not resume the spawned app",
                )
                raise FridaSessionError(
                    "frida_process_exited",
                    "Frida could not resume the spawned app",
                ) from exc

        with self._lock:
            self.timeline.mark_app_resumed()
            self.state = FridaSessionState.COLLECTING
        assert self.timeline.collection_started_at is not None
        return self.timeline.collection_started_at

    def wait_stable(self, timeout_seconds: float) -> bool:
        """Wait for the post-resume stability gate without hiding detach evidence."""

        if timeout_seconds < 0:
            raise ValueError("timeout_seconds must be non-negative")
        if self.execution_mode != "spawn_suspended":
            return True
        detached = self._detached_signal.wait(timeout_seconds)
        if not detached:
            self.post_resume_survival_ms = max(
                0,
                int(timeout_seconds * 1000),
            )
            return True
        if self.detached_reason == "application-requested" and self.crash is None:
            return True
        code = self.error_code or "process_exited"
        raise FridaSessionError(
            code,
            self.error_message or "Target process ended inside the stability window",
        )

    def _estimated_device_monotonic_ms(self) -> float:
        return _estimated_device_monotonic_ms_fn(self)

    def _existing_control(self, event: str) -> FridaControlEvent | None:
        for item in reversed(self._writer.control_events):
            if item.get("event") == event:
                return FridaControlEvent.model_validate(item)
        return None

    def emit_collection_started(self) -> FridaControlEvent:
        """Persist the collection baseline in the same device-time stream."""

        return _emit_collection_started(self)

    def emit_consent(
        self,
        *,
        source: str = "configured_delay",
    ) -> FridaControlEvent:
        """Emit the one consent boundary in the device-monotonic event stream."""

        return _emit_consent(self, source=source)

    def emit_control_event(
        self,
        event: dict[str, Any],
    ) -> FridaControlEvent:
        """Route coordinator controls through the session time authority."""

        return _emit_control_event(self, event)

    record_control_event = emit_control_event
    append_control_event = emit_control_event

    def write_events_json(self, output_path: str | Path) -> Path:
        """Publish validated messages as the compatibility JSON array."""

        return self._writer.write_events_json(output_path)

    def to_status(self) -> dict[str, Any]:
        return build_session_status(self)

    def _cleanup_owned_resources(self) -> None:
        errors: list[str] = []
        if self._script is not None:
            try:
                self._script.unload()
            except Exception:
                errors.append("script_unload_failed")
        if self._attached_session is not None:
            try:
                self._attached_session.detach()
            except Exception:
                errors.append("session_detach_failed")
        if not self._resumed and self.pid is not None and self._device_handle is not None:
            try:
                self._device_handle.kill(self.pid)
            except Exception:
                errors.append("suspended_process_kill_failed")
        with self._lock:
            self._cleanup_errors.extend(errors)
            self._stop_complete.set()

    def _emergency_kill(self) -> None:
        if self.pid is None or self._device_handle is None:
            return
        try:
            self._device_handle.kill(self.pid)
        except Exception:
            self._cleanup_errors.append("emergency_process_kill_failed")

    def stop(
        self,
        timeout_seconds: float | None = None,
        *,
        timeout: float | None = None,
    ) -> bool:
        """Stop only this session's resources; repeated calls are idempotent."""

        if timeout is not None:
            if timeout_seconds is not None:
                raise ValueError("provide only one stop timeout")
            timeout_seconds = timeout
        timeout = self.stop_timeout_seconds if timeout_seconds is None else timeout_seconds
        if timeout < 0:
            raise ValueError("timeout_seconds must be non-negative")

        wait_for_existing = False
        with self._lock:
            if self.state is FridaSessionState.STOPPED:
                return True
            if self._stop_attempted:
                wait_for_existing = True
                primary_error_code = self.error_code
                primary_error_message = self.error_message
            else:
                self._stop_attempted = True
                primary_error_code = self.error_code
                primary_error_message = self.error_message
                self.state = FridaSessionState.STOPPING

        if wait_for_existing:
            completed = self._stop_complete.wait(timeout)
            return completed and self.error_code != "frida_stop_timeout"

        worker = threading.Thread(
            target=self._cleanup_owned_resources,
            name=f"frida-stop-{self.session_id[:8]}",
            daemon=True,
        )
        worker.start()
        completed = self._stop_complete.wait(timeout)
        self.stopped_at = self.clock.utc_now()
        if self.timeline.collection_ended_at is None:
            self.timeline.mark_collection_ended()

        if not completed:
            self._emergency_kill()
            self.error_code = "frida_stop_timeout"
            self.error_message = "Frida session cleanup exceeded its deadline"
            self.state = FridaSessionState.FAILED
            return False

        if self._cleanup_errors:
            if primary_error_code is None:
                self.error_code = "frida_protocol_error"
                self.error_message = "Frida cleanup completed with errors"
            else:
                self.error_code = primary_error_code
                self.error_message = primary_error_message
            self.state = FridaSessionState.FAILED
            return False

        if primary_error_code is not None:
            self.error_code = primary_error_code
            self.error_message = primary_error_message
            self.state = FridaSessionState.FAILED
        else:
            self.state = FridaSessionState.STOPPED
        return True


__all__ = [
    "FridaAdapter",
    "FridaSession",
    "FridaSessionError",
    "FridaSessionState",
    "PythonFridaAdapter",
    "_classify_frida_exception",
    "_safe_datetime",
]

"""Stateless ADB device-proxy configuration and network visibility helpers."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from app.core.device import DeviceContext
from app.frida.traffic_diagnostics import summarize_proc_net

CommandRunner = Callable[[list[str]], dict[str, Any]]


def probe_proxy_reachable(
    device: DeviceContext,
    command_runner: CommandRunner,
    *,
    host: str,
    port: int,
) -> tuple[bool, bool | None]:
    """Device->proxy TCP probe run while the proxy is applied.

    Returns ``(proxy_probe_available, proxy_reachable)``. ``nc`` missing on the
    device marks the probe unavailable instead of claiming unreachability.
    """

    result = command_runner(
        device.adb_command(
            "shell",
            "echo",
            "PING",
            "|",
            "nc",
            "-w",
            "3",
            host,
            str(port),
        )
    )
    combined = f"{result.get('stderr') or ''}".casefold()
    if result.get("returncode") == 127 or "not found" in combined:
        return False, None
    return True, result.get("returncode") == 0


def resolve_target_uid(
    device: DeviceContext,
    command_runner: CommandRunner,
    *,
    package_name: str,
) -> int | None:
    """Resolve the target package uid from /proc (no cached state)."""

    if not package_name:
        return None
    pid_result = command_runner(device.adb_command("shell", "pidof", package_name))
    pid_text = str(pid_result.get("stdout") or "").strip().split()
    if not pid_text or not pid_text[0].isdigit():
        return None
    status_result = command_runner(
        device.adb_command("shell", "cat", f"/proc/{pid_text[0]}/status")
    )
    for line in str(status_result.get("stdout") or "").splitlines():
        if line.startswith("Uid:"):
            fields = line.split()
            if len(fields) >= 2 and fields[1].isdigit():
                return int(fields[1])
    return None


def snapshot_network_observation(
    device: DeviceContext,
    command_runner: CommandRunner,
    *,
    package_name: str | None,
) -> dict[str, Any]:
    """Summarize /proc/net tables into counts/booleans at window end."""

    tables: dict[str, str | None] = {}
    for name in ("tcp", "tcp6", "udp", "udp6"):
        result = command_runner(device.adb_command("shell", "cat", f"/proc/net/{name}"))
        tables[name] = str(result.get("stdout") or "") if result.get("returncode") == 0 else None
    summary = summarize_proc_net(**tables)
    summary["target_uid"] = (
        resolve_target_uid(device, command_runner, package_name=package_name)
        if package_name
        else None
    )
    return summary


def read_device_proxy(
    device: DeviceContext,
    command_runner: CommandRunner,
) -> tuple[bool, str]:
    """Read current global http_proxy setting on the target device."""

    current = command_runner(device.adb_command("shell", "settings", "get", "global", "http_proxy"))
    if current.get("returncode") != 0:
        return False, ""
    return True, str(current.get("stdout") or "").strip()


def apply_device_proxy(
    device: DeviceContext,
    command_runner: CommandRunner,
    *,
    target: str,
) -> bool:
    """Apply global http_proxy setting on the target device."""

    updated = command_runner(
        device.adb_command("shell", "settings", "put", "global", "http_proxy", target)
    )
    return updated.get("returncode") == 0


def restore_device_proxy(
    device: DeviceContext,
    command_runner: CommandRunner,
    *,
    original: str | None,
) -> bool:
    """Restore or delete global http_proxy setting on the target device."""

    if original and original.casefold() != "null":
        command = device.adb_command("shell", "settings", "put", "global", "http_proxy", original)
    else:
        command = device.adb_command("shell", "settings", "delete", "global", "http_proxy")
    result = command_runner(command)
    return result.get("returncode") == 0


__all__ = [
    "CommandRunner",
    "apply_device_proxy",
    "probe_proxy_reachable",
    "read_device_proxy",
    "resolve_target_uid",
    "restore_device_proxy",
    "snapshot_network_observation",
]

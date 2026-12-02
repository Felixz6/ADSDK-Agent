"""Process-local port lease pool and OS availability probing for MitmSession."""

from __future__ import annotations

import socket
import threading
from collections.abc import Callable, Iterable

from app.config import MITM_PORT_END, MITM_PORT_START

PortAvailabilityProbe = Callable[[str, int], bool]


class PortAllocationError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _port_is_available(host: str, port: int) -> bool:
    """Probe availability by binding; never connect to or signal an occupant."""

    try:
        addresses = socket.getaddrinfo(
            host,
            port,
            type=socket.SOCK_STREAM,
            flags=socket.AI_PASSIVE,
        )
    except OSError:
        return False
    for family, socktype, protocol, _canonical, address in addresses:
        try:
            with socket.socket(family, socktype, protocol) as probe:
                if family == socket.AF_INET6:
                    try:
                        probe.setsockopt(
                            socket.IPPROTO_IPV6,
                            socket.IPV6_V6ONLY,
                            1,
                        )
                    except OSError:
                        pass
                probe.bind(address)
                return True
        except OSError:
            continue
    return False


class PortPool:
    """Thread-safe process-local ownership registry for configured ports."""

    def __init__(
        self,
        ports: Iterable[int],
        *,
        availability_probe: PortAvailabilityProbe = _port_is_available,
    ) -> None:
        normalized = tuple(dict.fromkeys(int(port) for port in ports))
        if not normalized:
            raise ValueError("port pool must not be empty")
        if any(port < 1 or port > 65535 for port in normalized):
            raise ValueError("port pool values must be between 1 and 65535")
        self.ports = normalized
        self._availability_probe = availability_probe
        self._leases: dict[tuple[str, int], str] = {}
        self._lock = threading.RLock()

    def acquire(
        self,
        *,
        owner_id: str,
        host: str,
        requested_port: int | None = None,
    ) -> int:
        candidates = (requested_port,) if requested_port is not None else self.ports
        if requested_port is not None and requested_port not in self.ports:
            raise PortAllocationError(
                "mitm_port_not_configured",
                "requested mitm port is outside the configured pool",
            )

        occupied_count = 0
        leased_count = 0
        with self._lock:
            for port in candidates:
                key = (host, port)
                current_owner = self._leases.get(key)
                if current_owner is not None:
                    if current_owner == owner_id:
                        return port
                    leased_count += 1
                    continue
                if not self._availability_probe(host, port):
                    occupied_count += 1
                    continue
                self._leases[key] = owner_id
                return port

        if requested_port is not None and leased_count:
            raise PortAllocationError(
                "mitm_resource_busy",
                "requested mitm port is leased by another session",
            )
        if requested_port is not None and occupied_count:
            raise PortAllocationError(
                "mitm_port_in_use",
                "requested mitm port has an unknown occupant",
            )
        if occupied_count and not leased_count and len(candidates) == 1:
            raise PortAllocationError(
                "mitm_port_in_use",
                "configured mitm port has an unknown occupant",
            )
        raise PortAllocationError(
            "mitm_no_available_port",
            "no configured mitm port is available",
        )

    def release(self, *, owner_id: str, host: str, port: int) -> bool:
        """Release only an exact owner match."""

        key = (host, port)
        with self._lock:
            if self._leases.get(key) != owner_id:
                return False
            del self._leases[key]
            return True

    def owner(self, *, host: str, port: int) -> str | None:
        with self._lock:
            return self._leases.get((host, port))


def _default_port_pool() -> PortPool:
    return PortPool(range(MITM_PORT_START, MITM_PORT_END + 1))


# A global *resource manager* is intentional; no process, file handle, or
# "current session" is stored globally.
DEFAULT_PORT_POOL = _default_port_pool()

__all__ = [
    "DEFAULT_PORT_POOL",
    "PortAllocationError",
    "PortAvailabilityProbe",
    "PortPool",
    "_default_port_pool",
    "_port_is_available",
]

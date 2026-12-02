"""Fail-closed network egress policy and optional Linux enforcement backend.

The backend is deliberately opt-in through ``BOUNDARYX_EGRESS_BACKEND=systemd``.
It uses systemd's cgroup/BPF IPAddressDeny/IPAddressAllow policy and requires a
non-interactive privileged ``sudo systemd-run`` path. If any capability check
fails, active tools remain blocked.
"""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import os
from pathlib import Path
import shutil
import socket
import subprocess
from typing import Optional, Protocol, Sequence
from urllib.parse import urlsplit


PASSIVE_NETWORK_CLASSES = frozenset({"passive", "provider_dependent_passive", "passive_provider_dependent", "local_test"})


@dataclass(frozen=True)
class EgressDecision:
    allowed: bool
    enforcement: str
    reason: str
    backend: Optional["EgressBackend"] = None


class EgressBackend(Protocol):
    name: str

    def verify(self) -> tuple[bool, str]:
        """Return whether the backend can enforce a process-level boundary."""

    def wrap_argv(self, argv: Sequence[str], allowed_addresses: Sequence[str]) -> list[str]:
        """Return an argv that launches the child inside the enforced boundary."""


@dataclass(frozen=True)
class LinuxSystemdEgressBackend:
    """systemd transient-service IP allowlist backend for Linux.

    ``IPAddressDeny=any`` is applied first, then only the resolved target and
    resolver addresses are allowed. The backend is not selected automatically;
    installation must explicitly provision the privileged systemd-run path.
    """

    name: str = "linux-systemd-ipallowlist"
    sudo_binary: str = "/usr/bin/sudo"
    systemd_run_binary: str = "/usr/bin/systemd-run"

    def verify(self) -> tuple[bool, str]:
        if os.name != "posix" or not Path("/proc").exists():
            return False, "Linux /proc capability detection is unavailable"
        if shutil.which(self.sudo_binary) is None or shutil.which(self.systemd_run_binary) is None:
            return False, "sudo and systemd-run are required"
        try:
            result = subprocess.run(
                [
                    self.sudo_binary,
                    "-n",
                    self.systemd_run_binary,
                    "--wait",
                    "--pipe",
                    "--collect",
                    "-p",
                    "IPAddressDeny=any",
                    "/bin/true",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"systemd egress self-check failed: {exc}"
        if result.returncode != 0:
            detail = (result.stderr or "").strip()[-240:]
            return False, f"systemd egress self-check failed: {detail or result.returncode}"
        return True, "systemd IPAddressDeny/Allow enforcement self-check passed"

    def wrap_argv(self, argv: Sequence[str], allowed_addresses: Sequence[str]) -> list[str]:
        if not argv or any("\x00" in item for item in argv):
            raise ValueError("Cannot wrap an empty or invalid argv")
        normalized = sorted({str(ipaddress.ip_address(value)) for value in allowed_addresses})
        if not normalized:
            raise ValueError("An explicit egress allowlist is required")
        wrapped = [
            self.sudo_binary,
            "-n",
            self.systemd_run_binary,
            "--wait",
            "--pipe",
            "--collect",
            "-p",
            "IPAddressDeny=any",
        ]
        for address in normalized:
            wrapped.extend(["-p", f"IPAddressAllow={address}"])
        wrapped.append("--")
        wrapped.extend(argv)
        return wrapped


class NetworkEgressPolicy:
    """Conservative policy gate; active traffic is denied unless verified."""

    def __init__(self, backend: Optional[EgressBackend] = None) -> None:
        self.backend = backend or self._configured_backend()

    @staticmethod
    def _configured_backend() -> Optional[EgressBackend]:
        if os.environ.get("BOUNDARYX_EGRESS_BACKEND", "").strip().lower() != "systemd":
            return None
        if os.name != "posix":
            return None
        return LinuxSystemdEgressBackend()

    def evaluate(self, network_activity: str | None) -> EgressDecision:
        activity = (network_activity or "unspecified").strip().lower()
        if activity in PASSIVE_NETWORK_CLASSES:
            return EgressDecision(
                allowed=True,
                enforcement="preflight_only",
                reason="Passive/local execution only; program scope and provider policies still apply.",
            )
        if self.backend is not None:
            verified, reason = self.backend.verify()
            if verified:
                return EgressDecision(True, self.backend.name, reason, self.backend)
            return EgressDecision(False, "unavailable", reason)
        return EgressDecision(
            allowed=False,
            enforcement="unavailable",
            reason=(
                "Execution is disabled: network activity is active or unspecified, and "
                "BoundaryX has no verified OS-level per-process egress enforcement backend."
            ),
        )

    @staticmethod
    def allowed_addresses(targets: Sequence[str]) -> list[str]:
        """Resolve submitted targets before launch for the child allowlist.

        Resolution is bounded and only used to construct the OS policy. Tool
        output is still re-validated by ScopeGuard after execution.
        """
        addresses: set[str] = set()
        for target in targets:
            value = target.strip()
            parsed = urlsplit(value if "://" in value else f"//{value}")
            host = parsed.hostname
            if not host:
                continue
            try:
                addresses.add(str(ipaddress.ip_address(host)))
                continue
            except ValueError:
                pass
            try:
                for result in socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM):
                    addresses.add(result[4][0])
            except socket.gaierror:
                continue
        try:
            for line in Path("/etc/resolv.conf").read_text(encoding="utf-8").splitlines():
                if line.startswith("nameserver "):
                    candidate = line.split()[1]
                    ipaddress.ip_address(candidate)
                    addresses.add(candidate)
        except (OSError, IndexError, ValueError):
            pass
        return sorted(addresses)

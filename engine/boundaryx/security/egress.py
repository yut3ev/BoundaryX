"""Fail-closed network egress policy for external tool execution.

This module intentionally does not pretend that target preflight validation is
an OS firewall. Active network tools remain blocked until a verified OS-level
egress backend is implemented and wired into the process supervisor.
"""

from __future__ import annotations

from dataclasses import dataclass


ACTIVE_NETWORK_CLASSES = frozenset({"active_dns", "active_http", "active_network"})


@dataclass(frozen=True)
class EgressDecision:
    allowed: bool
    enforcement: str
    reason: str


class NetworkEgressPolicy:
    """Conservative policy gate; active traffic is denied without real isolation."""

    def __init__(self, backend_verified: bool = False) -> None:
        # A boolean supplied by a caller is not proof of firewall enforcement.
        # Keep this false until a trusted platform backend owns process launch.
        self._backend_verified = False

    def evaluate(self, network_activity: str | None) -> EgressDecision:
        activity = (network_activity or "unspecified").strip().lower()
        if activity in ACTIVE_NETWORK_CLASSES:
            return EgressDecision(
                allowed=False,
                enforcement="unavailable",
                reason=(
                    "Active network execution is disabled: BoundaryX has no verified "
                    "OS-level per-process egress enforcement backend configured."
                ),
            )
        return EgressDecision(
            allowed=True,
            enforcement="preflight_only",
            reason="No active network capability was declared; scope preflight still applies.",
        )

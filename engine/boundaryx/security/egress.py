"""Fail-closed network egress policy for external tool execution.

This module intentionally does not pretend that target preflight validation is
an OS firewall. Active network tools remain blocked until a verified OS-level
egress backend is implemented and wired into the process supervisor.
"""

from __future__ import annotations

from dataclasses import dataclass


ACTIVE_NETWORK_CLASSES = frozenset({"active_dns", "active_http", "active_network"})
PASSIVE_NETWORK_CLASSES = frozenset({"passive", "provider_dependent_passive", "passive_provider_dependent", "local_test"})


@dataclass(frozen=True)
class EgressDecision:
    allowed: bool
    enforcement: str
    reason: str


class NetworkEgressPolicy:
    """Conservative policy gate; active traffic is denied without real isolation."""

    def __init__(self) -> None:
        pass

    def evaluate(self, network_activity: str | None) -> EgressDecision:
        activity = (network_activity or "unspecified").strip().lower()
        if activity in PASSIVE_NETWORK_CLASSES:
            return EgressDecision(
                allowed=True,
                enforcement="preflight_only",
                reason="Passive/local execution only; program scope and provider policies still apply.",
            )
        return EgressDecision(
            allowed=False,
            enforcement="unavailable",
            reason=(
                "Execution is disabled: network activity is active or unspecified, and "
                "BoundaryX has no verified OS-level per-process egress enforcement backend."
            ),
        )

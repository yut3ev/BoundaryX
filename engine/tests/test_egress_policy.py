import pytest

from boundaryx.security.egress import NetworkEgressPolicy


@pytest.mark.parametrize("activity", ["active_dns", "active_http", "active_network"])
def test_active_network_is_denied_without_verified_os_backend(activity):
    decision = NetworkEgressPolicy().evaluate(activity)
    assert decision.allowed is False
    assert decision.enforcement == "unavailable"
    assert "OS-level" in decision.reason


@pytest.mark.parametrize("activity", ["passive", "provider_dependent_passive", "local_test"])
def test_non_active_activity_keeps_preflight_policy(activity):
    decision = NetworkEgressPolicy().evaluate(activity)
    assert decision.allowed is True
    assert decision.enforcement == "preflight_only"


def test_unspecified_network_activity_is_denied():
    decision = NetworkEgressPolicy().evaluate(None)
    assert decision.allowed is False
    assert decision.enforcement == "unavailable"

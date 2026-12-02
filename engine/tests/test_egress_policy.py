import pytest

from boundaryx.security.egress import LinuxSystemdEgressBackend, NetworkEgressPolicy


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


def test_systemd_backend_builds_deny_then_explicit_allowlist():
    argv = LinuxSystemdEgressBackend().wrap_argv(
        ["/usr/local/bin/httpx", "-u", "https://example.test"],
        ["93.184.216.34", "2001:db8::1", "93.184.216.34"],
    )
    assert argv[:8] == [
        "/usr/bin/sudo", "-n", "/usr/bin/systemd-run", "--wait",
        "--pipe", "--collect", "-p", "IPAddressDeny=any",
    ]
    assert "IPAddressAllow=93.184.216.34" in argv
    assert "IPAddressAllow=2001:db8::1" in argv
    assert argv[-4:] == ["--", "/usr/local/bin/httpx", "-u", "https://example.test"]


def test_systemd_backend_requires_non_empty_allowlist():
    with pytest.raises(ValueError, match="explicit egress allowlist"):
        LinuxSystemdEgressBackend().wrap_argv(["/bin/true"], [])

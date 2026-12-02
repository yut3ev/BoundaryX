import io
import socket

import pytest

from nextrace.http.client import HardenedHttpClient, ResponseTooLargeError, ScopeDenialError


def test_http_response_reader_enforces_limit_before_full_read():
    stream = io.BytesIO(b"0123456789")
    assert HardenedHttpClient._read_bounded(stream, 10) == b"0123456789"

    oversized = io.BytesIO(b"01234567890")
    with pytest.raises(ResponseTooLargeError, match="exceeded 10 bytes"):
        HardenedHttpClient._read_bounded(oversized, 10)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"timeout": 0},
        {"timeout": -1},
        {"max_redirects": -1},
        {"max_redirects": 21},
        {"max_response_bytes": 0},
        {"max_response_bytes": -1},
        {"timeout": True},
        {"timeout": float("nan")},
        {"max_redirects": True},
        {"max_response_bytes": True},
        {"allow_private_networks": "yes"},
    ],
)
def test_http_client_rejects_unsafe_resource_limits(kwargs):
    with pytest.raises(ValueError):
        HardenedHttpClient([], **kwargs)


def test_http_client_rejects_private_dns_answers_by_default(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type: [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", port))
        ],
    )
    client = HardenedHttpClient([])
    with pytest.raises(ScopeDenialError, match="Non-public destination"):
        client._resolve_pinned_addresses("example.com", 443)


def test_http_client_allows_private_dns_only_when_explicitly_enabled(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type: [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", port))
        ],
    )
    client = HardenedHttpClient([], allow_private_networks=True)
    assert client._resolve_pinned_addresses("example.com", 443) == ["127.0.0.1"]


def test_http_client_returns_public_addresses_for_connection_pinning(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type: [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("8.8.8.8", port))
        ],
    )
    client = HardenedHttpClient([])
    assert client._resolve_pinned_addresses("example.com", 443) == ["8.8.8.8"]


def test_cross_origin_redirect_strips_sensitive_and_custom_headers():
    headers = {
        "Authorization": "Bearer secret",
        "Cookie": "session=secret",
        "X-Api-Key": "custom-secret",
        "Host": "first.example.com",
        "Accept": "application/json",
        "User-Agent": "NEXTRACE test",
    }

    redirected = HardenedHttpClient._headers_for_redirect(
        headers,
        "https://first.example.com/start",
        "https://second.example.com/next",
    )

    assert redirected == {"Accept": "application/json", "User-Agent": "NEXTRACE test"}


def test_same_origin_redirect_retains_headers_and_https_downgrade_is_blocked():
    headers = {"Authorization": "Bearer secret", "Accept": "application/json"}
    assert HardenedHttpClient._headers_for_redirect(
        headers,
        "https://example.com:443/start",
        "https://example.com/next",
    ) == headers

    with pytest.raises(ScopeDenialError, match="HTTPS-to-HTTP"):
        HardenedHttpClient._headers_for_redirect(
            headers,
            "https://example.com/start",
            "http://example.com/next",
        )


def test_cross_origin_redirect_with_request_body_is_blocked():
    with pytest.raises(ScopeDenialError, match="request bodies"):
        HardenedHttpClient._headers_for_redirect(
            {"Content-Type": "application/json"},
            "https://first.example.com/start",
            "https://second.example.com/next",
            b'{"secret":"value"}',
        )

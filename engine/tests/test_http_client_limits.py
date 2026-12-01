import io

import pytest

from boundaryx.http.client import HardenedHttpClient, ResponseTooLargeError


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
    ],
)
def test_http_client_rejects_unsafe_resource_limits(kwargs):
    with pytest.raises(ValueError):
        HardenedHttpClient([], **kwargs)

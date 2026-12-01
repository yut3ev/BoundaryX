"""Hardened HTTP client with bounded I/O and per-hop scope enforcement."""

from __future__ import annotations

import logging
import ssl
from typing import Any, Dict, List, Optional
import urllib.error
import urllib.parse
import urllib.request

from boundaryx.domain.models import ScopeRule
from boundaryx.scope.guard import ScopeGuard

logger = logging.getLogger(__name__)


class ScopeDenialError(Exception):
    """Raised when an HTTP request or redirect violates the program scope guard."""


class ResponseTooLargeError(ValueError):
    """Raised when a response exceeds the configured in-memory body limit."""


class HardenedHttpResponse:
    """Represents a bounded HTTP response."""

    def __init__(self, status_code: int, headers: Dict[str, str], body: bytes, url: str) -> None:
        self.status_code = status_code
        self.headers = headers
        self.body = body
        self.url = url

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


class HardenedHttpClient:
    """HTTP client that validates every redirect and bounds response memory use."""

    REDIRECT_CODES = (301, 302, 303, 307, 308)

    def __init__(
        self,
        scope_rules: List[ScopeRule],
        timeout: float = 10.0,
        max_redirects: int = 5,
        verify_tls: bool = True,
        user_agent: str = "BoundaryX-Security-Engine/1.0",
        max_response_bytes: int = 5 * 1024 * 1024,
    ) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be greater than zero")
        if not 0 <= max_redirects <= 20:
            raise ValueError("max_redirects must be between 0 and 20")
        if max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be greater than zero")

        self.guard = ScopeGuard(scope_rules)
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.verify_tls = verify_tls
        self.user_agent = user_agent
        self.max_response_bytes = max_response_bytes

    @staticmethod
    def _read_bounded(stream: Any, limit: int) -> bytes:
        """Read at most limit bytes plus one sentinel byte, never an unbounded body."""
        body = stream.read(limit + 1)
        if len(body) > limit:
            raise ResponseTooLargeError(f"HTTP response exceeded {limit} bytes")
        return body

    def validate_url_in_scope(self, url: str) -> None:
        decision = self.guard.validate_target(url)
        if not decision.is_in_scope:
            reason = decision.denial_reason or "Target out of scope"
            raise ScopeDenialError(f"Request blocked by engine ScopeGuard: {reason}")

    def _build_opener(self) -> urllib.request.OpenerDirector:
        class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        handlers: List[Any] = [NoRedirectHandler()]
        context = ssl.create_default_context() if self.verify_tls else ssl._create_unverified_context()
        handlers.append(urllib.request.HTTPSHandler(context=context))
        return urllib.request.build_opener(*handlers)

    def request(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        data: Optional[bytes] = None,
        follow_redirects: bool = True,
    ) -> HardenedHttpResponse:
        method = method.upper()
        if not method.isalpha() or len(method) > 20:
            raise ValueError("Invalid HTTP method")
        current_url = url
        self.validate_url_in_scope(current_url)

        req_headers = dict(headers or {})
        if not any(key.lower() == "user-agent" for key in req_headers):
            req_headers["User-Agent"] = self.user_agent

        redirect_count = 0
        current_method = method
        current_data = data
        opener = self._build_opener()

        while True:
            parsed = urllib.parse.urlsplit(current_url)
            if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
                raise ScopeDenialError(f"Unsupported or invalid URL: {current_url}")

            req = urllib.request.Request(
                url=current_url,
                data=current_data,
                headers=req_headers,
                method=current_method,
            )

            try:
                with opener.open(req, timeout=self.timeout) as resp:
                    resp_headers = dict(resp.headers.items())
                    body = self._read_bounded(resp, self.max_response_bytes)
                    return HardenedHttpResponse(resp.status, resp_headers, body, current_url)
            except urllib.error.HTTPError as exc:
                try:
                    if exc.code in self.REDIRECT_CODES and follow_redirects:
                        if redirect_count >= self.max_redirects:
                            raise ScopeDenialError(
                                f"Too many redirects (exceeded limit of {self.max_redirects})"
                            )
                        location = exc.headers.get("Location") if exc.headers else None
                        if not location:
                            raise ScopeDenialError("Redirect response missing Location header")

                        next_url = urllib.parse.urljoin(current_url, location)
                        hop = self.guard.validate_redirect(current_url, next_url)
                        if not hop.is_in_scope:
                            reason = hop.denial_reason or "Redirect target out of scope"
                            raise ScopeDenialError(
                                f"Request blocked by engine ScopeGuard: {reason}"
                            )

                        if exc.code == 303 or (exc.code in (301, 302) and current_method == "POST"):
                            current_method, current_data = "GET", None
                        current_url = next_url
                        redirect_count += 1
                        continue

                    resp_headers = dict(exc.headers.items()) if exc.headers else {}
                    body = self._read_bounded(exc, self.max_response_bytes)
                    return HardenedHttpResponse(exc.code, resp_headers, body, current_url)
                finally:
                    exc.close()

    def get(self, url: str, **kwargs: Any) -> HardenedHttpResponse:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, data: Optional[bytes] = None, **kwargs: Any) -> HardenedHttpResponse:
        return self.request("POST", url, data=data, **kwargs)

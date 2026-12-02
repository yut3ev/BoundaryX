import json
from pathlib import Path
from typing import List
from urllib.parse import urlunsplit

from nextrace.domain.enums import AssetType
from nextrace.domain.models import Asset, HttpExchange, utc_now_iso
from nextrace.scope.guard import ScopeGuard
from nextrace.security.redaction import RedactionEngine
from nextrace.storage.repositories import AssetRepository

MAX_HAR_FILE_BYTES = 100 * 1024 * 1024  # 100 MB max HAR size


class HarImportError(ValueError):
    pass


class HarImporter:
    """
    Imports HTTP Archive (HAR 1.2) files from Burp Suite, OWASP ZAP, or browser devtools.
    Enforces file size limits and scrubs credentials before returning records.
    """

    def __init__(self, asset_repo: AssetRepository, redaction_engine: RedactionEngine = None):
        self.asset_repo = asset_repo
        self.redactor = redaction_engine or RedactionEngine()

    def import_file(self, file_path: Path, program_id: str, scope_guard: ScopeGuard) -> List[HttpExchange]:
        path = Path(file_path)
        if not path.exists():
            raise HarImportError(f"File not found: {file_path}")

        file_size = path.stat().st_size
        if file_size > MAX_HAR_FILE_BYTES:
            raise HarImportError(f"HAR file size ({file_size} bytes) exceeds limit ({MAX_HAR_FILE_BYTES} bytes)")

        try:
            content = path.read_text(encoding="utf-8", errors="replace")
            data = json.loads(content)
        except Exception as e:
            raise HarImportError(f"Failed to parse HAR JSON: {str(e)}") from e

        log_data = data.get("log", {})
        entries = log_data.get("entries", [])
        exchanges: List[HttpExchange] = []

        for entry in entries:
            req = entry.get("request", {})
            resp = entry.get("response", {})
            raw_url = req.get("url", "")
            if not raw_url:
                continue

            # Scope check
            decision = scope_guard.evaluate(raw_url)
            method = req.get("method", "GET").upper()

            # Redact headers
            req_headers = {h.get("name", ""): h.get("value", "") for h in req.get("headers", [])}
            resp_headers = {h.get("name", ""): h.get("value", "") for h in resp.get("headers", [])}
            redacted_req_headers = self.redactor.redact_headers(req_headers)
            redacted_resp_headers = self.redactor.redact_headers(resp_headers)
            redacted_url = self.redactor.redact_url(raw_url)

            # Register asset if in scope
            asset_id = None
            if decision.canonical_host and decision.canonical_host != "invalid":
                scheme = (decision.scheme or "https").lower()
                default_port = 443 if scheme == "https" else 80 if scheme == "http" else None
                authority = decision.canonical_host
                if decision.port is not None and decision.port != default_port:
                    authority = f"{authority}:{decision.port}"
                canonical_url = urlunsplit(
                    (scheme, authority, decision.canonical_path or "/", "", "")
                )
                asset = Asset(
                    program_id=program_id,
                    asset_type=AssetType.URL,
                    canonical_value=canonical_url,
                    display_value=redacted_url,
                    scope_status=decision.status,
                )
                self.asset_repo.upsert(asset)
                asset_id = asset.id

            exchange = HttpExchange(
                program_id=program_id,
                asset_id=asset_id,
                source_type="har_import",
                method=method,
                url_redacted=redacted_url,
                request_headers_redacted_json=redacted_req_headers,
                response_status=resp.get("status"),
                response_headers_redacted_json=redacted_resp_headers,
                duration_ms=int(entry.get("time", 0)),
                observed_at=entry.get("startedDateTime", utc_now_iso()),
            )
            exchanges.append(exchange)

        return exchanges

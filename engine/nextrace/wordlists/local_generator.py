"""Bounded, local-only extraction of safe wordlist suggestions from user-selected files."""
from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 8 * 1024 * 1024
MAX_WORDS = 5000
MAX_WORD_BYTES = 80

# Keep generated candidates useful as path/key suggestions, never shell fragments.
_ALLOWED = re.compile(r"^[A-Za-z0-9._~-]+$")
_WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~-]{0,79}")
_URL = re.compile(r"https?://[^\s\"'`<>]+", re.IGNORECASE)
_PATH = re.compile(r"(?<![A-Za-z0-9])/(?:[A-Za-z0-9._~-]+/?)+")
_JSON_KEY = re.compile(r"[\"']([A-Za-z0-9_$.-]{1,80})[\"']\s*:")
_JS_IDENTIFIER = re.compile(r"\b(?:fetch|axios\.(?:get|post|put|delete)|XMLHttpRequest|\.open)\s*\(\s*[\"'`]([^\"'`]{1,512})[\"'`]")
_SECRET = re.compile(
    r"(?i)(?:bearer\s+|(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|passwd|secret)\s*[:=]\s*)"
)
_TOKENISH = re.compile(r"^(?:eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{8,}|[A-Fa-f0-9]{32,}|[A-Za-z0-9_-]{40,})$")


class WordlistInputError(ValueError):
    """Raised for invalid input parameters or oversized selected files."""


def _safe_literal(value: str) -> bool:
    value = value.strip()
    if not value or len(value.encode("utf-8", errors="ignore")) > 512:
        return False
    if _SECRET.search(value) or _TOKENISH.fullmatch(value):
        return False
    return True


def _scope_host(scope: str | None) -> str | None:
    if scope is None:
        return None
    if not isinstance(scope, str) or not scope.strip() or len(scope) > 512:
        raise WordlistInputError("scope must be a non-empty host or HTTP(S) URL")
    raw = scope.strip()
    parsed = urlsplit(raw if "://" in raw else "https://" + raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
        raise WordlistInputError("scope must be a host or HTTP(S) URL without credentials")
    return parsed.hostname.lower().rstrip(".")


def _matches_scope(url: str, host: str | None) -> bool:
    if host is None:
        return True
    try:
        candidate = urlsplit(url).hostname
    except ValueError:
        return False
    return bool(candidate and (candidate.lower().rstrip(".") == host or candidate.lower().rstrip(".").endswith("." + host)))


def _add_candidate(candidate: str, output: list[str], seen: set[str]) -> None:
    normalized = candidate.strip().lower()
    if not normalized or len(normalized.encode("utf-8")) > MAX_WORD_BYTES:
        return
    if not _ALLOWED.fullmatch(normalized) or normalized in seen:
        return
    if len(output) >= MAX_WORDS:
        return
    seen.add(normalized)
    output.append(normalized)


def generate_wordlist(files: list[str | Path], scope: str | None = None) -> list[str]:
    """Read only explicitly supplied local files and return deduplicated suggestions.

    No URL is opened or fetched. URL arguments are treated as local paths and rejected
    unless a same-named local file exists (normally it will not).
    """
    if not isinstance(files, (list, tuple)) or not files or len(files) > 128:
        raise WordlistInputError("files must contain between 1 and 128 local paths")
    scoped_host = _scope_host(scope)
    total_bytes = 0
    output: list[str] = []
    seen: set[str] = set()
    for item in files:
        if not isinstance(item, (str, Path)):
            raise WordlistInputError("each input must be a local file path")
        raw_path = str(item)
        if raw_path.lower().startswith(("http://", "https://")):
            raise WordlistInputError("network URLs are not accepted; select a local file")
        path = Path(raw_path).expanduser()
        try:
            if not path.is_file():
                raise WordlistInputError("selected input is not a regular local file")
            size = path.stat().st_size
            if size > MAX_FILE_BYTES or total_bytes + size > MAX_TOTAL_BYTES:
                raise WordlistInputError("selected files exceed the local input size limit")
            data = path.read_bytes()
        except OSError as exc:
            # Do not include paths or file contents in error details/loggable messages.
            raise WordlistInputError("could not read selected local file") from exc
        total_bytes += len(data)
        text = data.decode("utf-8", errors="replace")

        # Route-like strings in JS and URL/HTML text. Only extract URL path when scoped host matches.
        for match in _URL.finditer(text):
            url = match.group(0).rstrip(".,);]")
            if _matches_scope(url, scoped_host):
                for segment in urlsplit(url).path.split("/"):
                    if segment:
                        _add_candidate(segment, output, seen)
        # Absolute URLs have already been handled above. Remove them before the
        # relative-path scan so an out-of-scope URL cannot leak its path tokens.
        route_text = _URL.sub(" ", text)
        for match in _PATH.finditer(route_text):
            for segment in match.group(0).split("/"):
                if segment:
                    _add_candidate(segment, output, seen)
        for match in _JSON_KEY.finditer(text):
            _add_candidate(match.group(1), output, seen)
        for match in _JS_IDENTIFIER.finditer(text):
            literal = match.group(1)
            if not _safe_literal(literal):
                continue
            if literal.startswith(("/", "http://", "https://")):
                if literal.startswith("http") and not _matches_scope(literal, scoped_host):
                    continue
                for segment in urlsplit(literal).path.split("/"):
                    if segment:
                        _add_candidate(segment, output, seen)
            else:
                for token in _WORD.findall(literal):
                    _add_candidate(token, output, seen)

        # Parse bounded JSON to capture keys even when formatting differs; no values are emitted.
        if path.suffix.lower() in {".json", ".jsonl"}:
            try:
                objects = [json.loads(line) for line in text.splitlines() if line.strip()] if path.suffix.lower() == ".jsonl" else [json.loads(text)]
            except (json.JSONDecodeError, RecursionError):
                objects = []
            stack = list(objects)
            visited = 0
            while stack and visited < MAX_WORDS:
                node = stack.pop()
                visited += 1
                if isinstance(node, dict):
                    for key, value in node.items():
                        if isinstance(key, str):
                            _add_candidate(key, output, seen)
                        if isinstance(value, (dict, list)):
                            stack.append(value)
                elif isinstance(node, list):
                    stack.extend(value for value in node if isinstance(value, (dict, list)))
    return output


MAX_INLINE_BYTES = 512 * 1024
MAX_INLINE_FILES = 20


def generate_wordlist_from_texts(files: list[dict[str, str]], scope: str | None = None) -> list[str]:
    """Process user-selected in-memory text using the same bounded local parser.

    Contents are written only to a private temporary directory so the established
    parser and JSON handling can be reused without keeping source files in app data.
    No URL is opened, and temporary inputs are removed before returning.
    """
    import tempfile

    if not isinstance(files, (list, tuple)) or not files or len(files) > MAX_INLINE_FILES:
        raise WordlistInputError(f"files must contain between 1 and {MAX_INLINE_FILES} selected files")
    total = 0
    with tempfile.TemporaryDirectory(prefix="nextrace-wordlist-") as temp_dir:
        paths: list[Path] = []
        for index, item in enumerate(files):
            if not isinstance(item, dict) or not isinstance(item.get("content"), str):
                raise WordlistInputError("each selected file must have text content")
            content = item["content"]
            size = len(content.encode("utf-8"))
            total += size
            if size > MAX_FILE_BYTES or total > MAX_INLINE_BYTES:
                raise WordlistInputError("selected file contents exceed the inline input size limit")
            raw_name = str(item.get("name", "input.txt"))[:128]
            suffix = Path(raw_name).suffix.lower()
            if suffix not in {".js", ".mjs", ".cjs", ".html", ".json", ".jsonl", ".txt"}:
                suffix = ".txt"
            path = Path(temp_dir) / f"input-{index}{suffix}"
            path.write_text(content, encoding="utf-8")
            paths.append(path)
        return generate_wordlist(paths, scope=scope)

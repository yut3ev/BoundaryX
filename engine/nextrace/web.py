"""Local-only browser bridge for the NEXTRACE engine.

The server intentionally binds to 127.0.0.1 only. It reuses the same allowlisted
CommandDispatcher as the Tauri sidecar; it is not a public HTTP API.
"""
from __future__ import annotations

import json
import logging
import queue
import secrets
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

from nextrace.ipc.protocol import IPCError, IPCResponse, parse_ipc_line

logger = logging.getLogger("nextrace.local_web")
MAX_BODY_BYTES = 10 * 1024 * 1024


class LocalWebServer:
    def __init__(self, dispatcher: Any, web_root: Path, port: int = 1420) -> None:
        self.dispatcher = dispatcher
        self.web_root = web_root.resolve()
        self.port = port
        self.token = secrets.token_urlsafe(32)
        self._subscribers: set[queue.Queue[dict[str, Any]]] = set()
        self._subscriber_lock = threading.Lock()
        self.httpd: ThreadingHTTPServer | None = None

    def emit_event(self, event: dict[str, Any]) -> None:
        with self._subscriber_lock:
            subscribers = list(self._subscribers)
        for subscriber in subscribers:
            try:
                subscriber.put_nowait(event)
            except queue.Full:
                logger.warning("Dropping a local web event because a subscriber is slow")

    def subscribe(self) -> queue.Queue[dict[str, Any]]:
        subscriber: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=100)
        with self._subscriber_lock:
            self._subscribers.add(subscriber)
        return subscriber

    def unsubscribe(self, subscriber: queue.Queue[dict[str, Any]]) -> None:
        with self._subscriber_lock:
            self._subscribers.discard(subscriber)

    def serve_forever(self) -> None:
        if not self.web_root.is_dir():
            raise FileNotFoundError(
                f"Frontend build was not found at {self.web_root}. Run 'npm run build' in apps/desktop first."
            )
        handler = self._handler_factory()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", self.port), handler)
        self.httpd.daemon_threads = True
        url = f"http://127.0.0.1:{self.port}/?{urlencode({'token': self.token})}"
        print(f"NEXTRACE Local Web Mode: {url}", flush=True)
        print("Bound to 127.0.0.1 only. Press Ctrl+C to stop.", flush=True)
        try:
            self.httpd.serve_forever(poll_interval=0.25)
        finally:
            self.httpd.server_close()

    def shutdown(self) -> None:
        if self.httpd is not None:
            self.httpd.shutdown()

    def _handler_factory(self) -> type[SimpleHTTPRequestHandler]:
        server = self

        class Handler(SimpleHTTPRequestHandler):
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                super().__init__(*args, directory=str(server.web_root), **kwargs)

            def log_message(self, fmt: str, *args: Any) -> None:
                logger.info("local-web %s - %s", self.address_string(), fmt % args)

            def _origin_allowed(self) -> bool:
                origin = self.headers.get("Origin")
                if not origin:
                    return True
                return origin in {
                    f"http://127.0.0.1:{server.port}",
                    f"http://localhost:{server.port}",
                }

            def _token_from_request(self) -> str:
                header = self.headers.get("X-NEXTRACE-Token", "")
                query = parse_qs(urlparse(self.path).query).get("token", [""])[0]
                return header or query

            def _authorized(self) -> bool:
                return self._origin_allowed() and secrets.compare_digest(self._token_from_request(), server.token)

            def _send_json(self, status: int, body: dict[str, Any]) -> None:
                encoded = json.dumps(body, separators=(",", ":")).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(encoded)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(encoded)

            def _reject(self, status: int, message: str) -> None:
                self._send_json(status, {"success": False, "error": {"code": "LOCAL_WEB_DENIED", "message": message}})

            def do_OPTIONS(self) -> None:  # noqa: N802
                if not self._origin_allowed():
                    self._reject(403, "Origin is not allowed")
                    return
                self.send_response(204)
                self.send_header("Access-Control-Allow-Origin", self.headers.get("Origin", ""))
                self.send_header("Access-Control-Allow-Headers", "Content-Type, X-NEXTRACE-Token")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.end_headers()

            def do_GET(self) -> None:  # noqa: N802
                path = urlparse(self.path).path
                if path == "/api/health":
                    self._send_json(200, {"ok": True, "mode": "local_web", "bind": "127.0.0.1"})
                    return
                if path == "/api/events":
                    self._stream_events()
                    return
                if path == "/" and not parse_qs(urlparse(self.path).query).get("token"):
                    target = "/?" + urlencode({"token": server.token})
                    self.send_response(302)
                    self.send_header("Location", target)
                    self.end_headers()
                    return
                if not path.startswith("/assets/") and "." not in Path(path).name and path != "/index.html":
                    self.path = "/index.html"
                super().do_GET()

            def do_POST(self) -> None:  # noqa: N802
                if urlparse(self.path).path != "/api/ipc":
                    self._reject(404, "Not found")
                    return
                if not self._authorized():
                    self._reject(403, "Local web token or origin is invalid")
                    return
                try:
                    size = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    size = 0
                if size <= 0 or size > MAX_BODY_BYTES:
                    self._reject(413, "Request body is missing or too large")
                    return
                try:
                    request = parse_ipc_line(self.rfile.read(size).decode("utf-8"))
                    response = server.dispatcher.dispatch(request)
                    if hasattr(response, "model_dump"):
                        payload = response.model_dump()
                    else:
                        payload = response
                    self._send_json(200, payload)
                except IPCError as error:
                    self._send_json(400, IPCResponse(
                        request_id="unknown", success=False, error=error.to_dict()
                    ).model_dump())
                except Exception:
                    logger.exception("Local web command failed")
                    self._send_json(500, {"request_id": "unknown", "success": False, "error": {"code": "LOCAL_WEB_ERROR", "message": "Command failed"}})

            def _stream_events(self) -> None:
                if not self._authorized():
                    self._reject(403, "Local web token or origin is invalid")
                    return
                subscriber = server.subscribe()
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Connection", "keep-alive")
                    self.send_header("X-Accel-Buffering", "no")
                    self.end_headers()
                    self.wfile.write(b": nextrace-local-web\n\n")
                    self.wfile.flush()
                    while True:
                        try:
                            event = subscriber.get(timeout=15)
                            data = json.dumps(event, separators=(",", ":")).encode("utf-8")
                            self.wfile.write(b"event: job\ndata: " + data + b"\n\n")
                        except queue.Empty:
                            self.wfile.write(b": heartbeat\n\n")
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError):
                    pass
                finally:
                    server.unsubscribe(subscriber)

        return Handler

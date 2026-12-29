"""HTTP transport for the controller (stdlib only).

Security posture of this transport
----------------------------------
* No TLS yet. Milestone 1 is loopback-only by default; anything not from a
  loopback address must present a bearer token, so a misconfigured bind does
  not silently expose an unauthenticated control plane.
* Tokens come from the environment (``--token-env``), never from a file in
  the repo.
* Bodies are capped (413) and must be JSON (415); unknown routes 404, wrong
  methods 405.
* Errors are structured and never include a traceback or internal path.
"""

from __future__ import annotations

import hmac
import json
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, List, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

from ..errors import (
    AvdsError,
    PayloadTooLargeError,
    UnauthorizedError,
    ValidationError,
)
from ..jsonutil import dump_json
from .service import ControllerService

logger = logging.getLogger(__name__)

DEFAULT_MAX_BODY = 64 * 1024
#: Read at most this much of an oversized body before answering 413, so the
#: client can see the response instead of getting a connection reset.
_OVERSIZE_DRAIN = 64 * 1024

_OPEN_ROUTES = (
    ("GET", ("healthz",)),
    ("GET", ("v1", "meta")),
    ("GET", ()),
)


class _ControllerHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: Tuple[str, int],
        service: ControllerService,
        auth_token: Optional[str],
        max_body: int,
    ) -> None:
        super().__init__(address, _Handler)
        self.service = service
        self.auth_token = auth_token
        self.max_body = int(max_body)


class _Handler(BaseHTTPRequestHandler):
    server_version = "AVDS-controller"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # -- entry points -------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._run("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._run("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._run("PUT")

    def do_PATCH(self) -> None:  # noqa: N802
        self._run("PATCH")

    def do_DELETE(self) -> None:  # noqa: N802
        self._run("DELETE")

    # -- plumbing -----------------------------------------------------
    def log_message(self, fmt: str, *args: Any) -> None:
        logger.debug("%s - %s", self.address_string(), fmt % args)

    def _run(self, method: str) -> None:
        try:
            segments = tuple(s for s in urlsplit(self.path).path.split("/") if s)
            if (method, segments) not in _OPEN_ROUTES and not self._authorized():
                raise UnauthorizedError(
                    "missing or invalid bearer token"
                    if self.server.auth_token
                    else "requests from non-loopback addresses require a bearer token"
                )
            status, payload = self._route(method, segments)
            self._send_json(status, payload)
        except AvdsError as exc:
            self._send_error(exc)
        except Exception:  # pragma: no cover - defensive
            logger.exception("unhandled error serving %s %s", method, self.path)
            self._send_json(
                500,
                {"error": {"code": "internal_error", "message": "internal controller error"}},
            )

    def _authorized(self) -> bool:
        token = self.server.auth_token
        if token is None:
            return self.client_address[0] in ("127.0.0.1", "::1", "localhost")
        header = self.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return False
        return hmac.compare_digest(header[len("Bearer ") :].strip(), token)

    def _route(self, method: str, segments: Tuple[str, ...]) -> Tuple[int, dict]:
        service: ControllerService = self.server.service

        if method == "GET":
            if segments == ("healthz",):
                return 200, {"status": "ok"}
            if segments == ():
                return 200, {"service": "avds-controller", "docs": "/v1/meta"}
            if segments == ("v1", "meta"):
                return 200, service.meta()
            if segments == ("v1", "agents"):
                agents = service.agents()
                return 200, {"count": len(agents), "agents": agents}
            if len(segments) == 3 and segments[:2] == ("v1", "agents"):
                return 200, service.agent(segments[2])
            if segments == ("v1", "policies"):
                query = parse_qs(urlsplit(self.path).query)
                agent_type = _one(query, "agent_type")
                state = _one(query, "state")
                return 200, service.policies(agent_type=agent_type, state=state)
            if len(segments) == 3 and segments[:2] == ("v1", "policies"):
                query = parse_qs(urlsplit(self.path).query)
                raw_version = _one(query, "version")
                version = None
                if raw_version is not None:
                    try:
                        version = int(raw_version)
                    except ValueError:
                        raise ValidationError(["query parameter 'version' must be an integer"])
                return 200, service.policy(segments[2], version)
            if len(segments) == 3 and segments[:2] == ("v1", "schemas"):
                return 200, service.schema_document(segments[2])

        if method == "POST":
            if segments == ("v1", "agents"):
                return 201, service.register(self._read_json())
            if len(segments) == 4 and segments[:2] == ("v1", "agents") and segments[3] == "heartbeat":
                return 200, service.heartbeat(segments[2], self._read_json())
            if segments == ("v1", "policies"):
                return 201, service.add_policy(self._read_json())

        allowed = self._allowed_methods(segments)
        if allowed:
            raise _MethodNotAllowed(allowed)
        raise _NotFound()

    def _allowed_methods(self, segments: Tuple[str, ...]) -> List[str]:
        if segments in (("v1", "agents"), ("v1", "policies")):
            return ["GET", "POST"]
        if segments == ("healthz",) or segments == () or segments == ("v1", "meta"):
            return ["GET"]
        if len(segments) == 3 and segments[:2] in (("v1", "agents"), ("v1", "policies"), ("v1", "schemas")):
            return ["GET"]
        if len(segments) == 4 and segments[3] == "heartbeat":
            return ["POST"]
        return []

    def _read_json(self) -> Any:
        content_type = (self.headers.get("Content-Type") or "").split(";")[0].strip()
        if content_type and content_type not in ("application/json", "text/json"):
            raise _UnsupportedMediaType()

        raw_length = self.headers.get("Content-Length")
        try:
            length = int(raw_length) if raw_length is not None else 0
        except ValueError:
            raise ValidationError(["Content-Length must be an integer"])
        if length < 0:
            raise ValidationError(["Content-Length must not be negative"])
        if length > self.server.max_body:
            self.rfile.read(min(length, _OVERSIZE_DRAIN))
            self.close_connection = True
            raise PayloadTooLargeError(
                "request body exceeds {} bytes".format(self.server.max_body)
            )
        if length == 0:
            raise ValidationError(["request body must contain a JSON object"])
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise ValidationError(["request body was truncated"])
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValidationError(["request body is not valid JSON: {}".format(exc)])

    def _method_not_allowed(self) -> None:
        allowed = ["GET", "POST"]
        self._send_json(
            405,
            {"error": {"code": "method_not_allowed", "message": "method not allowed"}},
            extra_headers={"Allow": ", ".join(allowed)},
        )

    def _send_error(self, exc: AvdsError) -> None:
        headers = {}
        if exc.status == 401:
            headers["WWW-Authenticate"] = 'Bearer realm="avds"'
        allowed = getattr(exc, "allowed", None)
        if exc.status == 405 and allowed:
            headers["Allow"] = ", ".join(allowed)
        self._send_json(exc.status, {"error": exc.to_dict()}, extra_headers=headers)

    def _send_json(self, status: int, payload: dict, extra_headers: Optional[dict] = None) -> None:
        body = dump_json(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)


class _NotFound(AvdsError):
    code = "not_found"
    status = 404

    def __init__(self, message: str = "resource not found") -> None:
        super().__init__(message)


class _MethodNotAllowed(AvdsError):
    code = "method_not_allowed"
    status = 405

    def __init__(self, allowed: List[str]) -> None:
        super().__init__(
            "method not allowed; allowed: {}".format(", ".join(allowed) or "none")
        )
        self.allowed = allowed


class _UnsupportedMediaType(AvdsError):
    code = "unsupported_media_type"
    status = 415

    def __init__(self, message: str = "Content-Type must be application/json") -> None:
        super().__init__(message)


def _one(query: dict, key: str) -> Optional[str]:
    values = query.get(key)
    if not values:
        return None
    return values[0]


class ControllerServer:
    """Lifecycle wrapper around the threaded HTTP server."""

    def __init__(
        self,
        service: Optional[ControllerService] = None,
        host: str = "127.0.0.1",
        port: int = 8081,
        auth_token: Optional[str] = None,
        max_body: int = DEFAULT_MAX_BODY,
    ) -> None:
        if auth_token is not None and len(auth_token) < 16:
            raise ValidationError(["auth token must be at least 16 characters"])
        self.service = service if service is not None else ControllerService()
        self.host = host
        self.port = int(port)
        self.auth_token = auth_token
        self.max_body = int(max_body)
        self._httpd: Optional[_ControllerHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def bind(self) -> int:
        if self._httpd is None:
            self._httpd = _ControllerHTTPServer(
                (self.host, self.port), self.service, self.auth_token, self.max_body
            )
            self.port = self._httpd.server_address[1]
        return self.port

    def start(self) -> int:
        if self._httpd is None:
            self.bind()
        if self._thread is None or not self._thread.is_alive():
            self._thread = threading.Thread(
                target=self._httpd.serve_forever,
                kwargs={"poll_interval": 0.05},
                name="avds-controller-http",
                daemon=True,
            )
            self._thread.start()
        return self.port

    def wait(self) -> None:
        if self._thread is None:
            if self._httpd is None:
                self.bind()
            self._httpd.serve_forever()
        else:
            self._thread.join()

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    @property
    def url(self) -> str:
        return "http://{}:{}".format(self.host, self.port)

    def __enter__(self) -> "ControllerServer":
        self.start()
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.stop()

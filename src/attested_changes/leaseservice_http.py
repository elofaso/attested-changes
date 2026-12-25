"""HTTP transport for the lease service. Not a production server.

Standard library only, for loopback use and the demo. There is no
authentication and no TLS: any local process that can reach the port can issue
with an approval token it holds, read every event (which names lease and session
ids) and every lease's evidence (plan, approval and lease tokens, check outputs),
consume steps, file the report and revoke. A verdict is accepted only with the
verifier's signature. The reply to an issue carries the credentials in clear
text. ``serve`` refuses a non-loopback host; a real deployment needs mutual
authentication on the gateway-to-service hop first.
"""

import http.client
import json
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
from typing import Any
from urllib.parse import quote, unquote, urlsplit

from .canonical import canonical_json
from .credentials.aws_sts import Credentials
from .enforcer import AdmitEvent, CompleteEvent
from .evidence import Entry
from .gate import Decision
from .leaseservice import LeaseIssueError, LeaseService, LeaseServiceError

MAX_BODY = 64 * 1024
# The verdict route only: it carries the check outputs.
MAX_VERDICT_BODY = 1024 * 1024
# How much of an oversized body is read and dropped so the client can see the 413.
_MAX_DRAIN = 1024 * 1024
_CREDENTIAL_TEXT = ("access_key_id", "secret_access_key", "session_token")


class _BadRequest(Exception):
    pass


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key in JSON object")
    return result


def _no_constants(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _fields(body: Any, **kinds: type | tuple[type, ...]) -> list[Any]:
    """Refuse anything but an object with exactly these keys and types."""
    if type(body) is not dict or sorted(body) != sorted(kinds):
        raise _BadRequest(f"body must hold exactly the keys: {', '.join(kinds)}")
    for name, kind in kinds.items():
        allowed = kind if isinstance(kind, tuple) else (kind,)
        if type(body[name]) not in allowed:
            raise _BadRequest(f"{name}: wrong type")
    return [body[name] for name in kinds]


def _event_to_dict(event: AdmitEvent | CompleteEvent) -> dict:
    common = {"time": event.time.isoformat(), "request_id": event.request_id, "tool": event.tool}
    if isinstance(event, CompleteEvent):
        return {
            "type": "complete",
            **common,
            "outcome": event.outcome,
            "lease_id": event.lease_id,
            "step_index": event.step_index,
            "step_id": event.step_id,
        }
    return {
        "type": "admit",
        **common,
        "lease_id": event.lease_id,
        "session_id": event.session_id,
        "decision": event.decision.to_dict(),
    }


def _event_from_dict(d: dict) -> AdmitEvent | CompleteEvent:
    time = datetime.fromisoformat(d["time"])
    if d["type"] == "complete":
        names = ("request_id", "tool", "outcome", "lease_id", "step_index", "step_id")
        return CompleteEvent(time, *(d[name] for name in names))
    if d["type"] != "admit":
        raise ValueError("unknown event type")
    return AdmitEvent(
        time,
        d["request_id"],
        d["tool"],
        d["lease_id"],
        d["session_id"],
        Decision.from_dict(d["decision"]),
    )


class _Handler(BaseHTTPRequestHandler):
    server: "ThreadedServer"
    timeout = 10

    def log_message(self, format: str, *args: Any) -> None:
        """Silent: request paths carry lease ids."""

    def do_GET(self) -> None:
        self._handle(self._get)

    def do_POST(self) -> None:
        self._handle(self._post)

    def _handle(self, route: Any) -> None:
        try:
            status, body = route()
        except _BadRequest as exc:
            status, body = 400, {"code": "BAD_REQUEST", "message": str(exc)}
        except LeaseIssueError as exc:
            status, body = 409, {"code": str(exc.code), "message": str(exc)}
        except LeaseServiceError as exc:
            status = {"UNKNOWN_LEASE": 404, "BAD_REQUEST": 400}.get(exc.code, 409)
            body = {"code": exc.code, "message": str(exc)}
        except Exception as exc:  # no traceback and no message: either may hold input
            status, body = 500, {"code": "INTERNAL", "message": type(exc).__name__}
        try:
            data = b"" if body is None else json.dumps(body).encode("ascii")
            self.send_response(status)
            if data:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
        except OSError:  # the client went away
            self.close_connection = True

    def _get(self) -> tuple[int, Any]:
        service = self.server.service
        match self.path.split("/"):
            case ["", "v1", "events"]:
                return 200, [_event_to_dict(e) for e in service.events]
            case ["", "v1", "leases", "ended"]:
                return 200, service.ended_leases()
            case ["", "v1", "leases", lease_id] if lease_id:
                return 200, service.status(unquote(lease_id))
            case ["", "v1", "leases", lease_id, "evidence"] if lease_id:
                return 200, [e.to_dict() for e in service.evidence(unquote(lease_id))]
        return 404, {"code": "NOT_FOUND", "message": "unknown path"}

    def _read(self, limit: int) -> bytes | None:
        """The body, or None if it is over ``limit``."""
        length = self.headers.get("Content-Length", "0")
        if self.headers.get("Transfer-Encoding") or not (length.isascii() and length.isdigit()):
            raise _BadRequest("a plain Content-Length is required")
        size = int(length)
        if size <= limit:
            return self.rfile.read(size)
        left = min(size, max(_MAX_DRAIN, 2 * limit))
        while left > 0:
            chunk = self.rfile.read(min(left, MAX_BODY))
            if not chunk:
                break
            left -= len(chunk)
        return None

    def _body(self, raw: bytes) -> Any:
        try:
            return json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=_unique_keys,
                parse_constant=_no_constants,
            )
        except (ValueError, RecursionError) as exc:
            raise _BadRequest(f"body is not valid JSON: {type(exc).__name__}") from exc

    def _post(self) -> tuple[int, Any]:
        parts = self.path.split("/")
        verdict = len(parts) == 5 and parts[:3] == ["", "v1", "leases"] and parts[4] == "verdict"
        limit = MAX_VERDICT_BODY if verdict else MAX_BODY
        raw = self._read(limit)
        if raw is None:
            return 413, {"code": "TOO_LARGE", "message": f"body over {limit} bytes"}
        service = self.server.service
        match parts:
            case ["", "v1", "leases"]:
                return 201, self._issue(service, self._body(raw))
            case ["", "v1", "leases", lease_id, "admit"] if lease_id:
                session_id, tool, args, request_id = _fields(
                    self._body(raw), session_id=str, tool=str, args=dict, request_id=str
                )
                decision = service.admit(unquote(lease_id), session_id, tool, args, request_id)
                return 200, decision.to_dict()
            case ["", "v1", "leases", lease_id, "complete"] if lease_id:
                data, outcome = _fields(self._body(raw), decision=dict, outcome=str)
                try:
                    decision = Decision.from_dict(data)
                except ValueError as exc:
                    raise _BadRequest(str(exc)) from exc
                service.complete(unquote(lease_id), decision, outcome)
                return 204, None
            case ["", "v1", "leases", lease_id, "revoke"] if lease_id:
                service.revoke(unquote(lease_id))
                return 204, None
            case ["", "v1", "leases", lease_id, "report"] if lease_id:
                session_id, text = _fields(self._body(raw), session_id=str, text=str)
                service.report(unquote(lease_id), session_id, text)
                return 204, None
            case ["", "v1", "leases", lease_id, "verdict"] if lease_id:
                token, outputs = _fields(self._body(raw), token=str, outputs=dict)
                service.submit_verdict(unquote(lease_id), token, outputs)
                return 204, None
        return 404, {"code": "NOT_FOUND", "message": "unknown path"}

    def _issue(self, service: LeaseService, body: Any) -> dict:
        token, session_id, seconds = _fields(
            body, approval_token=str, session_id=str, ttl_seconds=(int, float)
        )
        try:
            ttl = timedelta(seconds=seconds)
        except (OverflowError, ValueError) as exc:
            raise _BadRequest("ttl_seconds: out of range") from exc
        issued = service.issue(token, session_id, ttl)
        return {
            "lease_id": issued.lease.lease_id,
            "token": issued.token,
            "expires_at": issued.lease.expires_at.isoformat(),
            "credentials": {
                scope_id: {
                    **{name: getattr(found, name) for name in _CREDENTIAL_TEXT},
                    "expiration": found.expiration.isoformat(),
                }
                for scope_id, found in issued.credentials.items()
            },
        }


class ThreadedServer(ThreadingHTTPServer):
    """A running server, one thread per request. Stop it with ``shutdown``."""

    daemon_threads = True

    def __init__(self, service: LeaseService, host: str, port: int) -> None:
        super().__init__((host, port), _Handler)
        self.service = service
        self._thread = threading.Thread(
            target=self.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self._thread.start()

    @property
    def port(self) -> int:
        return self.server_address[1]

    def shutdown(self) -> None:
        """Stop serving and close the socket."""
        super().shutdown()
        self.server_close()
        self._thread.join()


def serve(service: LeaseService, host: str = "127.0.0.1", port: int = 0) -> ThreadedServer:
    """Serve ``service`` in a background thread. Port 0 picks a free one.

    Refuses (``ValueError``) a host that is not ``localhost`` or an IPv4 loopback
    address, because there is no authentication.
    """
    if host != "localhost":
        address = ip_address(host)
        if address.version != 4 or not address.is_loopback:
            raise ValueError(f"host: must be a loopback address, not {host!r}")
    return ThreadedServer(service, host, port)


@dataclass(frozen=True)
class RemoteLease:
    """What the service returns over HTTP for an issued lease."""

    lease_id: str
    token: str
    expires_at: datetime
    credentials: dict[str, Credentials]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


class LeaseServiceClient:
    """Raises ``LeaseServiceError`` on any transport, status or reply problem.

    Uses no proxy and follows no redirect, so calls and credentials go only to
    ``base_url``.
    """

    def __init__(self, base_url: str, timeout: float = 2.0) -> None:
        """Refuses (``ValueError``) a URL that is not http or https with a host."""
        parts = urlsplit(base_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("base_url: must be an http or https URL with a host")
        if parts.query or parts.fragment or parts.username or parts.password:
            raise ValueError("base_url: must not carry a query, fragment or user")
        _ = parts.port  # raises ValueError for a bad port
        self._base = base_url.rstrip("/")
        self._timeout = timeout
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)

    def issue(self, approval_token: str, session_id: str, ttl: timedelta) -> RemoteLease:
        body = {
            "approval_token": approval_token,
            "session_id": session_id,
            "ttl_seconds": ttl.total_seconds(),
        }
        data = self._request("POST", "/v1/leases", body, 201)
        try:
            credentials = {
                scope_id: Credentials(
                    *(found[name] for name in _CREDENTIAL_TEXT),
                    datetime.fromisoformat(found["expiration"]),
                )
                for scope_id, found in data["credentials"].items()
            }
            return RemoteLease(
                data["lease_id"],
                data["token"],
                datetime.fromisoformat(data["expires_at"]),
                credentials,
            )
        except Exception as exc:  # no chaining: the reply holds the secrets
            raise LeaseServiceError(f"bad issue reply: {type(exc).__name__}") from None

    def admit(
        self, lease_id: str, session_id: str, tool: str, args: dict, request_id: str = ""
    ) -> Decision:
        """Args the gate could not digest are not sent: JSON would silently alter some."""
        try:
            canonical_json(args)
        except Exception as exc:
            raise LeaseServiceError(f"args cannot be sent: {type(exc).__name__}: {exc}") from exc
        body = {"session_id": session_id, "tool": tool, "args": args, "request_id": request_id}
        data = self._request("POST", self._lease_path(lease_id, "admit"), body, 200)
        try:
            return Decision.from_dict(data)
        except Exception as exc:
            raise LeaseServiceError(f"bad admit reply: {exc}") from exc

    def complete(self, lease_id: str, decision: Decision, outcome: str) -> None:
        body = {"decision": decision.to_dict(), "outcome": outcome}
        self._request("POST", self._lease_path(lease_id, "complete"), body, 204)

    def revoke(self, lease_id: str) -> None:
        self._request("POST", self._lease_path(lease_id, "revoke"), {}, 204)

    def events(self) -> tuple[AdmitEvent | CompleteEvent, ...]:
        data = self._request("GET", "/v1/events", None, 200)
        try:
            return tuple(_event_from_dict(d) for d in data)
        except Exception as exc:
            raise LeaseServiceError(f"bad events reply: {type(exc).__name__}: {exc}") from exc

    def report(self, lease_id: str, session_id: str, text: str) -> None:
        body = {"session_id": session_id, "text": text}
        self._request("POST", self._lease_path(lease_id, "report"), body, 204)

    def submit_verdict(self, lease_id: str, token: str, outputs: dict | None = None) -> None:
        body = {"token": token, "outputs": outputs or {}}
        self._request("POST", self._lease_path(lease_id, "verdict"), body, 204)

    def ended_leases(self) -> list[str]:
        data = self._request("GET", "/v1/leases/ended", None, 200)
        if type(data) is not list or any(type(item) is not str for item in data):
            raise LeaseServiceError("bad ended reply")
        return data

    def status(self, lease_id: str) -> dict:
        data = self._request("GET", self._lease_path(lease_id), None, 200)
        if type(data) is not dict or sorted(data) != ["reason", "state", "verdict"]:
            raise LeaseServiceError("bad status reply")
        return data

    def evidence(self, lease_id: str) -> tuple[Entry, ...]:
        data = self._request("GET", self._lease_path(lease_id, "evidence"), None, 200)
        try:
            return tuple(Entry.from_dict(d) for d in data)
        except Exception as exc:
            raise LeaseServiceError(f"bad evidence reply: {type(exc).__name__}: {exc}") from exc

    def _lease_path(self, lease_id: str, action: str | None = None) -> str:
        # The id comes from a caller's header: quoted whole, it cannot change the route.
        try:
            suffix = "" if action is None else f"/{action}"
            return f"/v1/leases/{quote(lease_id, safe='')}{suffix}"
        except Exception as exc:
            raise LeaseServiceError(f"lease_id: {type(exc).__name__}") from exc

    def _request(self, method: str, path: str, body: Any, expected: int) -> Any:
        try:
            data = None if body is None else json.dumps(body, allow_nan=False).encode("ascii")
            request = urllib.request.Request(
                self._base + path,
                data=data,
                method=method,
                headers={"Content-Type": "application/json"},
            )
            with self._opener.open(request, timeout=self._timeout) as response:
                status, raw = response.status, response.read()
        except urllib.error.HTTPError as exc:
            raise self._refused(exc) from None
        except (OSError, http.client.HTTPException, ValueError, TypeError) as exc:
            # Not chained: a partly read reply stays attached to some of these.
            raise LeaseServiceError(f"{method} failed: {type(exc).__name__}: {exc}") from None
        if status != expected:
            raise LeaseServiceError(f"{method}: unexpected status {status}")
        if expected == 204:
            return None
        try:
            return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys)
        except Exception as exc:  # no chaining: the reply may hold secrets
            raise LeaseServiceError(f"{method}: reply is not JSON: {type(exc).__name__}") from None

    @staticmethod
    def _refused(error: urllib.error.HTTPError) -> LeaseServiceError:
        code, message = None, ""
        try:
            with error:
                found = json.loads(error.read(MAX_BODY))
            code, message = found.get("code"), found.get("message", "")
        except Exception:  # a body we cannot read changes nothing: still a failure
            pass
        return LeaseServiceError(f"HTTP {error.code}: {code or ''} {message}".strip(), code)

"""The fake target behind HTTP, in its own process. Not a production server.

It stands in for the gateway and the cloud together: ``/call`` reaches the target
only through ``GatedTarget`` with a ``RemoteAdmitter``, and ``/read`` offers only
``FakeReader.tools``. It listens on loopback only.

Not enforced: there is no authentication and no TLS, so any local process that
can reach the port can read the target, and can call it with a live lease's ids.
The state file is read once, at start, and never written.
"""

import json
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .canonical import canonical_json
from .cli import Parser, fail, stop_on_signals, wait
from .enforcer import CallContext, RemoteAdmitter, _unique_keys
from .faketarget import FakeTarget, GatedTarget
from .gate import Decision
from .leaseservice import LeaseServiceError
from .leaseservice_http import MAX_BODY, LeaseServiceClient, _BadRequest, _fields, _Handler
from .readers import CheckReader, FakeReader, ReadError, ReadRefused


class _TargetHandler(_Handler):
    """Body limits, parsing and error replies are the lease service's."""

    server: "FakeTargetServer"

    def _get(self) -> tuple[int, Any]:
        return 404, {"code": "NOT_FOUND", "message": "unknown path"}

    def _post(self) -> tuple[int, Any]:
        raw = self._read(MAX_BODY)
        if raw is None:
            return 413, {"code": "TOO_LARGE", "message": f"body over {MAX_BODY} bytes"}
        match self.path:
            case "/call":
                return self._call(self._body(raw))
            case "/read":
                return self._read_tool(self._body(raw))
        return 404, {"code": "NOT_FOUND", "message": "unknown path"}

    def _call(self, body: Any) -> tuple[int, Any]:
        session_id, lease_id, tool, args, request_id = _fields(
            body,
            session_id=str,
            lease_id=(str, type(None)),
            tool=str,
            args=dict,
            request_id=str,
        )
        ctx = CallContext(session_id, lease_id, tool, args, request_id)
        try:
            with self.server.lock:
                result = self.server.gated.call(ctx)
        except Exception as exc:  # admitted, then failed; the message may hold input
            return 409, {"code": "CALL_FAILED", "message": type(exc).__name__}
        if isinstance(result, Decision):
            return 403, {"code": str(result.code), "message": result.message}
        return 200, {"result": result}

    def _read_tool(self, body: Any) -> tuple[int, Any]:
        tool, args = _fields(body, tool=str, args=dict)
        try:
            with self.server.lock:
                output = self.server.reader.read(tool, args)
        except ReadRefused as exc:
            return 403, {"code": "READ_REFUSED", "message": str(exc)}
        except Exception as exc:
            return 409, {"code": "READ_FAILED", "message": type(exc).__name__}
        return 200, {"output": output}


class FakeTargetServer(ThreadingHTTPServer):
    """Listening on 127.0.0.1 once built; ``start`` serves in a background thread."""

    daemon_threads = True

    def __init__(self, target: FakeTarget, service_url: str) -> None:
        """Refuses (``ValueError``) a service URL the lease client refuses."""
        admitter = RemoteAdmitter(LeaseServiceClient(service_url))
        super().__init__(("127.0.0.1", 0), _TargetHandler)
        self.gated = GatedTarget(target, admitter)
        self.reader = FakeReader(target)
        # FakeTarget is not safe for concurrent use.
        self.lock = threading.Lock()
        self._thread = threading.Thread(
            target=self.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"

    def start(self) -> None:
        self._thread.start()

    def shutdown(self) -> None:
        """Stop serving and close the socket."""
        super().shutdown()
        self.server_close()
        self._thread.join()


class HttpFakeReader(CheckReader):
    """``FakeReader`` over HTTP. Anything but a whole reply is a ``ReadError``."""

    tools = FakeReader.tools

    def __init__(self, url: str, timeout: float = 2.0) -> None:
        """Refuses (``ValueError``) a URL the lease client refuses."""
        # The same transport: no proxy, no redirect, errors for bad replies.
        self._http = LeaseServiceClient(url, timeout)

    def read(self, tool: str, args: dict) -> Any:
        """Refuses (``ReadRefused``) another tool without a call."""
        if tool not in self.tools:
            raise ReadRefused(f"not a read tool: {tool!r}")
        try:
            canonical_json(args)  # JSON would silently alter some other values
            reply = self._http._request("POST", "/read", {"tool": tool, "args": args}, 200)
        except (LeaseServiceError, TypeError, ValueError) as exc:
            raise ReadError(f"{tool} failed: {exc}") from exc
        if type(reply) is not dict or list(reply) != ["output"]:
            raise ReadError(f"{tool}: bad reply")
        return reply["output"]


def _load_state(path: str) -> FakeTarget:
    """Refuses anything but an object with ``security_groups`` and ``tags``."""
    data = json.loads(Path(path).read_bytes(), object_pairs_hook=_unique_keys)
    if type(data) is not dict or sorted(data) != ["security_groups", "tags"]:
        raise ValueError(f"{path}: must hold exactly the keys security_groups, tags")
    if any(type(value) is not dict for value in data.values()):
        raise ValueError(f"{path}: security_groups and tags must be objects")
    return FakeTarget(data["security_groups"], data["tags"])


def main(argv: list[str] | None = None) -> int:
    parser = Parser(prog="python -m attested_changes.faketarget_http", allow_abbrev=False)
    parser.add_argument("--service-url", required=True)
    parser.add_argument("--state", required=True)
    try:
        options = parser.parse_args(argv)
        server = FakeTargetServer(_load_state(options.state), options.service_url)
        stopped = stop_on_signals()
        server.start()
        try:
            print(server.url, flush=True)
            wait(stopped)
        finally:
            server.shutdown()
    except SystemExit as exc:
        return int(exc.code or 0)
    except Exception as exc:
        return fail(exc)
    return 0


if __name__ == "__main__":
    sys.exit(main())

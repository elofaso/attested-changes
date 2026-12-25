import http.client
import json
import logging
import traceback
from contextlib import contextmanager
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest

from attested_changes import (
    CallContext,
    LeaseServiceError,
    Plan,
    RefusalCode,
    RemoteAdmitter,
    approve,
)
from attested_changes.leaseservice_http import LeaseServiceClient, serve
from conftest import T0, make_service, plan_dict, scoped_plan_dict

TTL = timedelta(minutes=30)
HOST = {"host": "a.example.com"}


@pytest.fixture
def parts(clock):
    plan = Plan.from_dict(scoped_plan_dict())
    service, approver, sts = make_service(clock, plan)
    server = serve(service)
    client = LeaseServiceClient(f"http://127.0.0.1:{server.port}/")
    yield service, client, approve(plan, "approver@example.com", approver, T0), server
    server.shutdown()


def request(server, method, path, body=None, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=5)
    try:
        connection.request(method, path, body, headers or {})
        response = connection.getresponse()
        data = response.read()
        return response.status, json.loads(data) if data else None
    finally:
        connection.close()


def test_whole_flow(parts, capfd, caplog):
    caplog.set_level(logging.DEBUG)
    service, client, token, _ = parts
    lease = client.issue(token, "session-1", TTL)
    assert lease.expires_at == T0 + TTL
    assert lease.credentials["tagger"].secret_access_key == "fake-secret-1"
    assert lease.credentials["reader"].expiration == lease.expires_at
    decision = client.admit(lease.lease_id, "session-1", "host.stop", HOST, "r1")
    assert decision.allowed and decision.step_id == "stop"
    assert client.complete(lease.lease_id, decision, "returned") is None
    assert not client.admit(lease.lease_id, "session-1", "host.stop", HOST, "r2").allowed
    client.revoke(lease.lease_id)
    refused = client.admit(lease.lease_id, "session-1", "host.snapshot", HOST, "r3")
    assert refused.code is RefusalCode.GATE_SEALED
    assert client.events() == service.events
    assert len(service.events) == 4
    out, err = capfd.readouterr()
    for text in (repr(lease), repr(service.events), caplog.text, out, err):
        assert "fake-secret" not in text and "fake-token" not in text
    assert err == ""


def test_types_survive_the_wire(clock):
    """1 and 1.0 digest differently; JSON over HTTP must keep them apart."""
    plan = Plan.from_dict(
        {
            "ticket": "CHG-0001",
            "steps": [{"id": "a", "tool": "t", "args": {"n": 1.0, "é": "é"}}],
            "checks": plan_dict()["checks"],
        }
    )
    service, approver, _ = make_service(clock, plan)
    server = serve(service)
    try:
        client = LeaseServiceClient(f"http://127.0.0.1:{server.port}")
        lease_id = client.issue(approve(plan, "a", approver, T0), "s", TTL).lease_id
        assert not client.admit(lease_id, "s", "t", {"n": 1, "é": "é"}).allowed
        assert client.admit(lease_id, "s", "t", {"n": 1.0, "é": "é"}).allowed
    finally:
        server.shutdown()


@pytest.mark.parametrize("args", [{1: "a"}, {"a": (1,)}, {"a": float("nan")}])
def test_args_json_would_alter_are_not_sent(parts, args):
    service, client, _, _ = parts
    with pytest.raises(LeaseServiceError, match="cannot be sent"):
        client.admit("lease-1", "session-1", "t", args)
    assert service.events == ()


@pytest.mark.parametrize(
    "lease_id", ["x/revoke#", "x/revoke?", "../events", "a b", "é", "%2F", "."]
)
def test_lease_id_cannot_change_the_route(parts, lease_id):
    service, client, token, _ = parts
    client.issue(token, "session-1", TTL)
    decision = client.admit(lease_id, "session-1", "host.stop", HOST)
    assert decision.code is RefusalCode.NO_LEASE
    assert service.events[-1].lease_id == lease_id


def test_issue_errors_are_409_with_a_code(parts):
    _, client, token, server = parts
    client.issue(token, "session-1", TTL)
    with pytest.raises(LeaseServiceError) as raised:
        client.issue(token, "session-1", TTL)
    assert raised.value.code == "APPROVAL_REUSED"
    with pytest.raises(LeaseServiceError) as raised:
        client.issue("junk", "session-1", TTL)
    assert raised.value.code == "BAD_APPROVAL"
    body = json.dumps({"approval_token": token, "session_id": "s", "ttl_seconds": 7200})
    status, found = request(server, "POST", "/v1/leases", body)
    assert (status, found["code"]) == (409, "TTL_TOO_LONG")


def test_unknown_lease_revoke_and_bad_completion(parts):
    _, client, token, server = parts
    with pytest.raises(LeaseServiceError) as raised:
        client.revoke("nope")
    assert raised.value.code == "UNKNOWN_LEASE"
    assert request(server, "POST", "/v1/leases/nope/revoke", "{}")[0] == 404
    lease_id = client.issue(token, "session-1", TTL).lease_id
    decision = client.admit(lease_id, "session-1", "host.stop", HOST)
    with pytest.raises(LeaseServiceError) as raised:
        client.complete("nope", decision, "returned")
    assert raised.value.code == "UNKNOWN_DECISION"


GOOD_ADMIT = {"session_id": "s", "tool": "t", "args": {}, "request_id": "r"}
GOOD_ISSUE = {"approval_token": "t", "session_id": "s", "ttl_seconds": 60}


@pytest.mark.parametrize(
    "path, body",
    [
        ("/v1/leases", "{"),
        ("/v1/leases", "[]"),
        ("/v1/leases", ""),
        ("/v1/leases", b"\xff"),
        ("/v1/leases", {**GOOD_ISSUE, "extra": 1}),
        ("/v1/leases", {**GOOD_ISSUE, "ttl_seconds": "60"}),
        ("/v1/leases", {**GOOD_ISSUE, "ttl_seconds": True}),
        ("/v1/leases", {**GOOD_ISSUE, "ttl_seconds": 1e300}),
        ("/v1/leases/x/admit", {**GOOD_ADMIT, "args": []}),
        ("/v1/leases/x/admit", {"tool": "t"}),
        ("/v1/leases/x/admit", '{"tool":"a","tool":"b"}'),
        (
            "/v1/leases/x/admit",
            '{"session_id":"s","tool":"t","args":{"a":NaN},"request_id":"r"}',
        ),
        ("/v1/leases/x/complete", {"decision": {}, "outcome": "returned"}),
    ],
)
def test_malformed_is_400(parts, path, body):
    server = parts[3]
    if isinstance(body, dict):
        body = json.dumps(body)
    assert request(server, "POST", path, body)[0] == 400


def test_bad_content_length_is_400(parts):
    assert request(parts[3], "POST", "/v1/leases", None, {"Content-Length": "-1"})[0] == 400


@pytest.mark.parametrize(
    "method, path",
    [
        ("GET", "/"),
        ("GET", "/v1/leases"),
        ("POST", "/v1/events"),
        ("POST", "/v1/leases/x"),
        ("POST", "/v1/leases//admit"),
        ("POST", "/v1/leases/x/other"),
        ("POST", "/v2/leases"),
    ],
)
def test_unknown_path_is_404(parts, method, path):
    assert request(parts[3], method, path, "{}" if method == "POST" else None)[0] == 404


@pytest.mark.parametrize("size", [64 * 1024 + 1, 300 * 1024])
def test_large_body_is_413(parts, size):
    assert request(parts[3], "POST", "/v1/leases", b"x" * size)[0] == 413


def test_body_at_the_limit_is_read(parts):
    assert request(parts[3], "POST", "/v1/leases", b"x" * (64 * 1024))[0] == 400


@pytest.mark.parametrize("host", ["0.0.0.0", "192.0.2.1", "example.com", "::1"])
def test_serve_refuses_non_loopback(parts, host):
    with pytest.raises(ValueError):
        serve(parts[0], host)


@pytest.mark.parametrize(
    "url",
    ["", "127.0.0.1:1", "file:///etc/hosts", "http://", "http://u:p@localhost", "http://h:x"],
)
def test_client_refuses_bad_urls(url):
    with pytest.raises(ValueError):
        LeaseServiceClient(url)


def context():
    return CallContext("session-1", "lease-1", "host.stop", HOST, "r1")


def test_connection_refused_is_service_unavailable(clock):
    server = serve(make_service(clock)[0])
    port = server.port
    server.shutdown()
    client = LeaseServiceClient(f"http://127.0.0.1:{port}")
    with pytest.raises(LeaseServiceError):
        client.admit("lease-1", "session-1", "host.stop", HOST)
    admitter = RemoteAdmitter(client)
    decision = admitter.admit(context())
    assert not decision.allowed and decision.code is RefusalCode.SERVICE_UNAVAILABLE
    assert admitter.events[-1].decision == decision


@contextmanager
def fake_server(status, body, headers=()):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self.send_response(200)
            data = json.dumps({"allowed": True}).encode()
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    try:
        yield LeaseServiceClient(f"http://127.0.0.1:{server.server_address[1]}", timeout=1)
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize(
    "status, body, headers",
    [
        (200, b"not json", ()),
        (200, b"{}", ()),
        (200, b'{"allowed":true}', ()),
        (201, b"{}", ()),
        (500, b"<html>", ()),
        (302, b"", (("Location", "/elsewhere"),)),
    ],
)
def test_bad_replies_fail_closed(status, body, headers):
    with fake_server(status, body, headers) as client:
        decision = RemoteAdmitter(client).admit(context())
    assert not decision.allowed and decision.code is RefusalCode.SERVICE_UNAVAILABLE


@pytest.mark.parametrize(
    "body",
    [
        b'{"credentials":{"a":{"secret_access_key":"s3cr3t"}}}',
        b'{"secret_access_key":"s3cr3t"',
        b'{"lease_id":"l","token":"t","expires_at":"2026-01-01T00:00:00+00:00",'
        b'"credentials":{"a":{"access_key_id":"A","secret_access_key":"s3cr3t",'
        b'"session_token":"s3cr3t","expiration":"soon"}}}',
    ],
)
def test_bad_issue_reply_hides_secrets(body):
    with fake_server(201, body) as client:
        with pytest.raises(LeaseServiceError) as raised:
            client.issue("token", "session-1", TTL)
    assert "s3cr3t" not in "".join(traceback.format_exception(raised.value))
    assert raised.value.__cause__ is None


def test_evidence_report_status_and_verdict_routes(world):
    server = serve(world.service)
    try:
        client = LeaseServiceClient(f"http://127.0.0.1:{server.port}")
        lease_id = world.issue()
        assert client.ended_leases() == []
        assert client.status(lease_id)["state"] == "active"
        client.report(lease_id, "session-1", "done")
        with pytest.raises(LeaseServiceError) as raised:
            client.report(lease_id, "session-1", "done")
        assert raised.value.code == "REPORT_EXISTS"
        world.run(lease_id, service=client)
        assert client.events() == world.service.events
        assert client.ended_leases() == [lease_id]
        assert client.evidence(lease_id) == world.service.evidence(lease_id)
        with pytest.raises(LeaseServiceError) as raised:
            client.submit_verdict(lease_id, "junk")
        assert raised.value.code == "BAD_VERDICT"
        for call in (client.status, client.evidence):
            with pytest.raises(LeaseServiceError) as raised:
                call("nope")
            assert raised.value.code == "UNKNOWN_LEASE"
    finally:
        server.shutdown()


@pytest.mark.parametrize(
    "size, status", [(64 * 1024 + 1, 400), (1024 * 1024, 400), (1024 * 1024 + 1, 413)]
)
def test_only_the_verdict_route_takes_a_large_body(parts, size, status):
    assert request(parts[3], "POST", "/v1/leases/x/verdict", b"x" * size)[0] == status
    assert request(parts[3], "POST", "/v1/leases/x/report", b"x" * size)[0] == 413


@pytest.mark.parametrize(
    "path, body",
    [
        ("/v1/leases/x/report", {"session_id": "s"}),
        ("/v1/leases/x/report", {"session_id": "s", "text": 1}),
        ("/v1/leases/x/verdict", {"token": "t"}),
        ("/v1/leases/x/verdict", {"token": "t", "outputs": []}),
    ],
)
def test_malformed_new_routes_are_400(parts, path, body):
    assert request(parts[3], "POST", path, json.dumps(body))[0] == 400


@pytest.mark.parametrize(
    "status, body", [(200, b'{"allowed":true}'), (200, b"[1]"), (500, b"<html>")]
)
def test_bad_replies_to_the_verifier_fail_closed(status, body):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    try:
        client = LeaseServiceClient(f"http://127.0.0.1:{server.server_address[1]}", timeout=1)
        for call in (client.ended_leases, lambda: client.status("x"), lambda: client.evidence("x")):
            with pytest.raises(LeaseServiceError):
                call()
    finally:
        server.shutdown()
        server.server_close()

import http.client
import json
import signal

import pytest

from attested_changes import ReadError, ReadRefused
from attested_changes import faketarget_http
from attested_changes.faketarget_http import FakeTargetServer, HttpFakeReader, main
from attested_changes.leaseservice_http import MAX_BODY, serve
from conftest import GROUP, RULE, STEPS
from test_cli import EMPTY, spawn  # noqa: F401  (a fixture)

TOOL, ARGS = STEPS[0]
DOWN = "http://127.0.0.1:9"


@pytest.fixture
def parts(world):
    """The lease service and the target, each on a real loopback port."""
    service = serve(world.service)
    server = FakeTargetServer(world.target, f"http://127.0.0.1:{service.port}")
    server.start()
    yield world, server
    server.shutdown()
    service.shutdown()


def post(server_url: str, path: str, body, method="POST", headers=None):
    port = int(server_url.rsplit(":", 1)[1])
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    data = body if isinstance(body, str | bytes) else json.dumps(body)
    try:
        connection.request(method, path, data, headers or {})
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


def call_body(lease_id, tool=TOOL, args=ARGS, session_id="session-1"):
    return {
        "session_id": session_id,
        "lease_id": lease_id,
        "tool": tool,
        "args": args,
        "request_id": "r1",
    }


def rules(world) -> list:
    return world.target.security_groups[GROUP]["rules"]


def test_an_admitted_call_runs_and_is_recorded(parts):
    world, server = parts
    lease_id = world.issue()
    assert post(server.url, "/call", call_body(lease_id)) == (200, {"result": {}})
    assert rules(world) == [RULE]
    tool, args = STEPS[1]
    assert post(server.url, "/call", call_body(lease_id, tool, args))[0] == 200
    assert world.service.status(lease_id)["reason"] == "completed"


@pytest.mark.parametrize(
    "changes, code",
    [
        ({"args": {**ARGS, "port": 22}}, "STEP_MISMATCH"),
        ({"lease_id": None}, "NO_LEASE"),
        ({"lease_id": "0" * 32}, "NO_LEASE"),
        ({"session_id": "other"}, "LEASE_SESSION_MISMATCH"),
        ({"tool": "revoke_ingress"}, "STEP_MISMATCH"),
    ],
)
def test_a_refused_call_changes_nothing(parts, changes, code):
    world, server = parts
    body = {**call_body(world.issue()), **changes}
    status, found = post(server.url, "/call", body)
    assert (status, found["code"]) == (403, code), found
    assert rules(world) == [] and world.target.tags == {}


def test_with_the_service_down_a_call_is_refused(world):
    server = FakeTargetServer(world.target, DOWN)
    server.start()
    try:
        status, found = post(server.url, "/call", call_body("0" * 32))
    finally:
        server.shutdown()
    assert (status, found["code"]) == (403, "SERVICE_UNAVAILABLE")
    assert rules(world) == []


def test_an_admitted_call_that_fails_is_an_error(parts):
    world, server = parts
    lease_id = world.issue()
    del world.target.security_groups[GROUP]
    status, found = post(server.url, "/call", call_body(lease_id))
    assert (status, found) == (409, {"code": "CALL_FAILED", "message": "KeyError"})
    assert world.service.status(lease_id)["reason"] == "step_error"


def test_read(parts):
    world, server = parts
    reader = HttpFakeReader(server.url)
    assert reader.tools == {"describe_security_group", "list_tags"}
    assert reader.read("describe_security_group", {"group_id": GROUP}) == {"rules": []}
    assert reader.read("list_tags", {"resource_id": GROUP}) == {}


@pytest.mark.parametrize("tool", ["authorize_ingress", "tag_resource", "call", "__init__"])
def test_read_refuses_anything_but_a_read(parts, tool):
    world, server = parts
    status, found = post(server.url, "/read", {"tool": tool, "args": ARGS})
    assert (status, found["code"]) == (403, "READ_REFUSED")
    assert rules(world) == [] and world.target.tags == {}


def test_the_reader_refuses_another_tool_without_a_call():
    with pytest.raises(ReadRefused):
        HttpFakeReader(DOWN).read("authorize_ingress", ARGS)


@pytest.mark.parametrize("args", [{"group_id": "sg-none"}, {}, {"nope": 1}])
def test_a_failed_read_is_an_error_not_an_empty_result(parts, args):
    _, server = parts
    status, found = post(server.url, "/read", {"tool": "describe_security_group", "args": args})
    assert (status, found["code"]) == (409, "READ_FAILED")
    with pytest.raises(ReadError, match="READ_FAILED"):
        HttpFakeReader(server.url).read("describe_security_group", args)


def test_the_reader_with_nothing_listening_is_an_error():
    with pytest.raises(ReadError):
        HttpFakeReader(DOWN).read("list_tags", {"resource_id": GROUP})


@pytest.mark.parametrize("reply", [{}, {"output": 1, "more": 2}, []])
def test_the_reader_refuses_another_reply(monkeypatch, reply):
    reader = HttpFakeReader(DOWN)
    monkeypatch.setattr(reader._http, "_request", lambda *args: reply)
    with pytest.raises(ReadError, match="bad reply"):
        reader.read("list_tags", {"resource_id": GROUP})


@pytest.mark.parametrize("path", ["/read", "/call"])
@pytest.mark.parametrize(
    "body",
    ["{", "[]", "", b"\xff", '{"tool": "list_tags", "tool": "x", "args": {}}', {"tool": 1}],
)
def test_a_bad_request_is_an_error(parts, path, body):
    _, server = parts
    status, found = post(server.url, path, body)
    assert (status, found["code"]) == (400, "BAD_REQUEST")


def test_body_limit_and_unknown_paths(parts):
    _, server = parts
    status, found = post(server.url, "/read", "x" * (MAX_BODY + 1))
    assert (status, found["code"]) == (413, "TOO_LARGE")
    assert post(server.url, "/state", {})[0] == 404
    assert post(server.url, "/read", None, method="GET")[0] == 404


def test_it_listens_on_loopback_only(world):
    server = FakeTargetServer(world.target, DOWN)
    try:
        assert server.server_address[0] == "127.0.0.1"
    finally:
        server.server_close()


@pytest.mark.parametrize(
    "state",
    [
        "{",
        "[]",
        '{"tags": {}}',
        '{"security_groups": [], "tags": {}}',
        '{"security_groups": {}, "tags": {}, "tags": {}}',
    ],
)
def test_a_bad_state_file_is_refused(tmp_path, capsys, monkeypatch, state):
    # A file that is accepted must end the test, not serve forever.
    monkeypatch.setattr(faketarget_http, "stop_on_signals", lambda: lambda: True)
    path = tmp_path / "state.json"
    path.write_text(state)
    assert main(["--service-url", DOWN, "--state", str(path)]) == 1
    out, err = capsys.readouterr()
    assert out == "" and err.startswith("error: ") and err.count("\n") == 1


def test_usage_error(capsys):
    assert main([]) == 2
    out, err = capsys.readouterr()
    assert out == "" and err.startswith("error: ") and err.count("\n") == 1


@pytest.mark.parametrize("send", [signal.SIGTERM, signal.SIGINT])
def test_the_process(tmp_path, spawn, send):  # noqa: F811
    path = tmp_path / "state.json"
    path.write_text(json.dumps(EMPTY))
    process = spawn(faketarget_http.__name__, "--service-url", DOWN, "--state", path)
    url = process.line()
    assert url.startswith("http://127.0.0.1:")
    reader = HttpFakeReader(url)
    assert reader.read("describe_security_group", {"group_id": GROUP}) == {"rules": []}
    status, found = post(url, "/call", call_body("0" * 32))
    assert (status, found["code"]) == (403, "SERVICE_UNAVAILABLE")
    assert reader.read("describe_security_group", {"group_id": GROUP}) == {"rules": []}
    assert process.finish(send) == 0
    assert process.out == [f"{url}\n"] and process.err == []
    assert json.loads(path.read_text()) == EMPTY

import copy
import json
import os
import queue
import signal
import stat
import subprocess
import sys
import threading
import tomllib
import urllib.error
import urllib.request
from datetime import timedelta
from pathlib import Path

import pytest

from attested_changes import Plan, cli, plan_hash, verify_approval
from attested_changes.keyfiles import load_verifier
from attested_changes.leaseservice_http import LeaseServiceClient
from conftest import GROUP, RULE, STEPS, scope_dict, target_plan_dict, write_ticket

ROOT = Path(__file__).resolve().parents[1]
TIMEOUT = 30
TTL = timedelta(minutes=15)
EMPTY = {"security_groups": {GROUP: {"rules": []}}, "tags": {}}
DONE = {"security_groups": {GROUP: {"rules": [RULE]}}, "tags": {GROUP: {"change": "CHG-0001"}}}


def own_plan(**extra) -> dict:
    """A copy to change: ``target_plan_dict`` shares its arguments with ``STEPS``."""
    return copy.deepcopy(target_plan_dict(**extra))


class Process:
    """A child running ``python -m MODULE``, with its output lines as they come."""

    def __init__(self, module: str, *args: object) -> None:
        env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
        self.popen = subprocess.Popen(
            [sys.executable, "-m", module, *map(str, args)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        self.lines: queue.Queue[str] = queue.Queue()
        self.out, self.err = [], []
        self._threads = [
            threading.Thread(target=self._drain, args=args, daemon=True)
            for args in ((self.popen.stdout, self.out, self.lines), (self.popen.stderr, self.err))
        ]
        for thread in self._threads:
            thread.start()

    def _drain(self, stream, kept, lines=None) -> None:
        for line in stream:
            kept.append(line)
            if lines is not None:
                lines.put(line.rstrip("\n"))

    def line(self) -> str:
        try:
            return self.lines.get(timeout=TIMEOUT)
        except queue.Empty:
            raise AssertionError(f"no output; stderr: {self.err}") from None

    def finish(self, send: int | None = None) -> int:
        if send is not None:
            self.popen.send_signal(send)
        code = self.popen.wait(TIMEOUT)
        for thread in self._threads:
            thread.join(TIMEOUT)
        return code

    def kill(self) -> None:
        if self.popen.poll() is None:
            self.popen.kill()
        self.finish()
        self.popen.stdout.close()
        self.popen.stderr.close()


@pytest.fixture
def spawn():
    started: list[Process] = []

    def start(module: str, *args: object) -> Process:
        started.append(Process(module, *args))
        return started[-1]

    yield start
    for process in started:
        process.kill()


def run(capsys, *args: object) -> tuple[int, str, str]:
    """``main`` in this process."""
    code = cli.main([str(a) for a in args])
    out, err = capsys.readouterr()
    return code, out, err


def one_error(err: str, text: str) -> None:
    assert err.startswith("error: ") and err.count("\n") == 1, err
    assert text in err and "Traceback" not in err
    assert all(" " <= c <= "~" for c in err[:-1])


class Files:
    """Three key pairs, a plan and its ticket in a temporary directory."""

    def __init__(self, root: Path) -> None:
        self.root = root
        for name in ("approver", "service", "verifier"):
            assert cli.main(["keygen", str(root / name)]) == 0
        self.plans, self.tickets = root / "plans", root / "tickets"
        self.plans.mkdir()
        self.plan = self.write_plan(target_plan_dict())
        write_ticket(self.tickets)

    def write_plan(self, data: dict) -> Path:
        path = self.plans / "plan.json"
        path.write_text(json.dumps(data))
        return path

    def key(self, name: str) -> Path:
        return self.root / f"{name}.key"

    def pub(self, name: str) -> Path:
        return self.root / f"{name}.pub"

    def digest(self) -> str:
        return plan_hash(Plan.from_dict(json.loads(self.plan.read_text())))

    def approve(self, *extra: object) -> list[str]:
        key = self.key("approver")
        args = ["approve", self.plan, "--key", key, "--approver", "approver@example.com"]
        return [str(a) for a in (*args, *extra)]

    def serve(self, **changes: object) -> list[str]:
        options = {
            "--key": self.key("service"),
            "--approver-pub": self.pub("approver"),
            "--verifier-pub": self.pub("verifier"),
            "--plans": self.plans,
            "--tickets": self.tickets,
            "--evidence": self.root / "evidence",
        }
        options.update({f"--{k.replace('_', '-')}": v for k, v in changes.items()})
        return ["serve", *(str(a) for pair in options.items() for a in pair)]

    def verify(self, service_url: str, reader_url: str, *mode: object, **changes) -> list[str]:
        options = {
            "--key": self.key("verifier"),
            "--approver-pub": self.pub("approver"),
            "--service-pub": self.pub("service"),
            "--service-url": service_url,
            "--tickets": self.tickets,
            "--reader": "fake",
            "--reader-url": reader_url,
        }
        options.update({f"--{k.replace('_', '-')}": v for k, v in changes.items()})
        flat = [a for pair in options.items() for a in pair]
        return ["verify", *(str(a) for a in (*flat, *(mode or ("--once",))))]

    def secrets(self) -> list[str]:
        return [self.key(n).read_text().splitlines()[1] for n in ("approver", "service", "verifier")]


@pytest.fixture
def files(tmp_path, capsys) -> Files:
    found = Files(tmp_path)
    capsys.readouterr()
    return found


class Deployment:
    """``serve`` and the fake target, each its own process."""

    def __init__(self, files: Files, spawn, state: dict, **changes) -> None:
        self.files = files
        self.serve = spawn("attested_changes", *files.serve(**changes))
        self.service_url = self.serve.line()
        path = files.root / "state.json"
        path.write_text(json.dumps(state))
        self.target = spawn(
            "attested_changes.faketarget_http",
            "--service-url",
            self.service_url,
            "--state",
            path,
        )
        self.target_url = self.target.line()
        self.client = LeaseServiceClient(self.service_url)

    def issue(self) -> str:
        out = self.files.root / f"token-{len(list(self.files.root.glob('token-*')))}"
        args = self.files.approve("--hash", self.files.digest(), "--out", out)
        assert cli.main(args) == 0
        self.token = out.read_text()
        return self.client.issue(self.token, "session-1", TTL).lease_id

    def post(self, path: str, body: dict) -> tuple[int, dict]:
        request = urllib.request.Request(
            self.target_url + path, json.dumps(body).encode(), method="POST"
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=TIMEOUT) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, json.loads(exc.read())

    def call(self, lease_id: str, tool: str, args: dict) -> tuple[int, dict]:
        body = {"session_id": "session-1", "lease_id": lease_id, "tool": tool, "args": args}
        return self.post("/call", {**body, "request_id": "r"})


# keygen


def test_keygen(tmp_path, capsys):
    name = tmp_path / "k"
    assert run(capsys, "keygen", name) == (0, f"wrote {name}.key and {name}.pub\n", "")
    assert stat.S_IMODE((tmp_path / "k.key").stat().st_mode) == 0o600


def test_keygen_leaves_an_existing_key_alone(tmp_path, capsys):
    name = tmp_path / "k"
    run(capsys, "keygen", name)
    before = (tmp_path / "k.key").read_bytes(), (tmp_path / "k.pub").read_bytes()
    code, out, err = run(capsys, "keygen", name)
    assert (code, out) == (1, "")
    one_error(err, "already exists")
    assert ((tmp_path / "k.key").read_bytes(), (tmp_path / "k.pub").read_bytes()) == before


# approve


def test_approve_shows_the_plan_and_signs_nothing(files, capsys):
    files.plan = files.write_plan(
        target_plan_dict(description="Open 443", credentials=[scope_dict()])
    )
    before = sorted(files.root.rglob("*"))
    code, out, err = run(capsys, *files.approve())
    assert (code, err) == (0, "")
    assert sorted(files.root.rglob("*")) == before
    lines = out.splitlines()
    assert lines[:2] == ['ticket: "CHG-0001"', 'description: "Open 443"']
    assert [line.split(":")[0] for line in lines[2:-1]] == [
        "step 1",
        "step 2",
        "check 1",
        "check 2",
        "scope 1",
    ]
    assert lines[-1] == f"hash: {files.digest()}"
    # What is shown is everything the hash covers.
    shown = [(line.split(":")[0], line.partition(": ")[2]) for line in lines]
    rebuilt = {
        "ticket": json.loads(shown[0][1]),
        "description": json.loads(shown[1][1]),
        "steps": [json.loads(v) for k, v in shown if k.startswith("step ")],
        "checks": [json.loads(v) for k, v in shown if k.startswith("check ")],
        "credentials": [json.loads(v) for k, v in shown if k.startswith("scope ")],
    }
    assert plan_hash(Plan.from_dict(rebuilt)) == files.digest()


def test_approve_shows_empty_lists(files, capsys):
    files.write_plan({**target_plan_dict(), "checks": []})
    out = run(capsys, *files.approve())[1]
    assert "checks: none\nscopes: none\n" in out


def test_plan_text_cannot_forge_lines_or_hide(files, capsys):
    nasty = "a\nhash: 0000\r\x1b[2K\x7f\u202e\u2066\u200b\u2028é"
    data = own_plan(description=nasty)
    data["steps"][0]["args"]["cidr"] = nasty
    data["steps"][0]["tool"] = nasty
    data["checks"][0]["select"] = nasty
    data["checks"][1]["expect"]["value"] = {nasty: nasty}
    files.write_plan(data)
    code, out, _ = run(capsys, *files.approve())
    assert code == 0
    assert all(" " <= c <= "~" or c == "\n" for c in out)
    assert len(out.splitlines()) == 8
    assert [line for line in out.splitlines() if line.startswith("hash:")] == [
        f"hash: {files.digest()}"
    ]
    assert "\\u202e" in out and "\\u007f" in out


def test_approve_signs_the_named_hash(files, capsys):
    out_file = files.root / "token"
    previous = os.umask(0)
    try:
        code, out, err = run(
            capsys, *files.approve("--hash", files.digest(), "--out", out_file)
        )
    finally:
        os.umask(previous)
    assert (code, out, err) == (0, f"signed: {files.digest()}\n", "")
    assert stat.S_IMODE(out_file.stat().st_mode) == 0o600
    token = out_file.read_text()
    approval = verify_approval(token, load_verifier(files.pub("approver")))
    assert (approval.plan_hash, approval.ticket, approval.approver) == (
        files.digest(),
        "CHG-0001",
        "approver@example.com",
    )
    assert token not in out + err


def test_a_plan_swapped_after_reading_is_not_signed(files, capsys):
    read = run(capsys, *files.approve())[1].splitlines()[-1].removeprefix("hash: ")
    data = own_plan()
    data["steps"][0]["args"]["port"] = 22
    files.write_plan(data)
    out_file = files.root / "token"
    code, out, err = run(capsys, *files.approve("--hash", read, "--out", out_file))
    assert (code, out) == (1, "")
    one_error(err, "nothing signed")
    assert not out_file.exists()


def test_approve_leaves_an_existing_output_alone(files, capsys):
    out_file = files.root / "token"
    out_file.write_text("keep")
    code, out, err = run(capsys, *files.approve("--hash", files.digest(), "--out", out_file))
    assert (code, out) == (1, "")
    one_error(err, "already exists")
    assert out_file.read_text() == "keep"


@pytest.mark.parametrize("found", [0o640, 0o604])
def test_approve_refuses_an_exposed_key(files, capsys, found):
    files.key("approver").chmod(found)
    out_file = files.root / "token"
    code, out, err = run(capsys, *files.approve("--hash", files.digest(), "--out", out_file))
    assert (code, out) == (1, "")
    one_error(err, "group or others have permission")
    assert not out_file.exists()
    assert not any(secret in err for secret in files.secrets())


@pytest.mark.parametrize(
    "text, reason",
    [
        ("{", "JSONDecodeError"),
        ('{"ticket": "CHG-0001", "ticket": "CHG-0002"}', "duplicate key"),
        (json.dumps({**target_plan_dict(), "plan_hash": "0" * 64}), "does not match"),
        (json.dumps({**target_plan_dict(), "bad\nkey\u202e": 1}), "unknown key"),
        ("[]", "must be an object"),
    ],
)
def test_approve_refuses_a_bad_plan_on_one_line(files, capsys, text, reason):
    files.plan.write_text(text)
    code, out, err = run(capsys, *files.approve())
    assert (code, out) == (1, "")
    one_error(err, reason)


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["nope"],
        ["keygen"],
        ["keygen", "a", "b\nc"],
        ["approve", "p.json"],
        ["approve", "p.json", "--key", "k", "--approver", "a", "--hash", "h"],
        ["approve", "p.json", "--key", "k", "--approver", "a", "--out", "f"],
        ["approve", "p.json", "--key", "k", "--approver", "a", "--ha", "h"],
    ],
)
def test_usage_errors_are_one_line_and_exit_2(capsys, args):
    code, out, err = run(capsys, *args)
    assert (code, out) == (2, "")
    one_error(err, "")


@pytest.mark.parametrize(
    "extra, reason",
    [
        ([], "--once --interval is required"),
        (["--once", "--interval", "1"], "not allowed with"),
        (["--interval", "0"], "must be a positive number"),
        (["--interval", "-1"], "must be a positive number"),
        (["--interval", "nan"], "must be a positive number"),
        (["--interval", "inf"], "must be a positive number"),
        (["--once", "--region", "us-east-1"], "takes --reader-url and not --region"),
        (["--once", "--reader", "aws"], "takes --region and not --reader-url"),
    ],
)
def test_verify_usage_errors(capsys, extra, reason):
    args = ["verify", "--key", "k", "--approver-pub", "a", "--service-pub", "s"]
    args += ["--service-url", "u", "--tickets", "t", "--reader", "fake", "--reader-url", "r"]
    code, out, err = run(capsys, *args, *extra)
    assert (code, out) == (2, "")
    one_error(err, reason)


# serve and verify refusals


@pytest.mark.parametrize("name", ["approver-pub", "verifier-pub"])
def test_serve_refuses_a_private_key_as_a_public_one(files, capsys, name):
    changes = {name.replace("-", "_"): files.key(name.removesuffix("-pub"))}
    code, out, err = run(capsys, *files.serve(**changes))
    assert (code, out) == (1, "")
    one_error(err, "holds a private key")


@pytest.mark.parametrize("other", ["approver", "service"])
def test_serve_refuses_a_shared_verifier_key(files, capsys, other):
    code, out, err = run(capsys, *files.serve(verifier_pub=files.pub(other)))
    assert (code, out) == (1, "")
    one_error(err, "must all differ")


@pytest.mark.parametrize("other", ["approver", "service"])
def test_verify_refuses_another_holders_key(files, capsys, other):
    """Nothing listens at the URL: the refusal comes before any call."""
    url = "http://127.0.0.1:9"
    code, out, err = run(capsys, *files.verify(url, url, key=files.key(other)))
    assert (code, out) == (2, "")
    one_error(err, f"the verifier's key is the {other}'s key")


def test_serve_listens_on_loopback_only(files, capsys, monkeypatch):
    bound = []
    real = cli.serve_http

    def record(*args, **kwargs):
        server = real(*args, **kwargs)
        bound.append(server.server_address[0])
        return server

    monkeypatch.setattr(cli, "serve_http", record)
    monkeypatch.setattr(cli, "stop_on_signals", lambda: lambda: True)
    code, out, _ = run(capsys, *files.serve())
    assert code == 0 and bound == ["127.0.0.1"]
    assert out.startswith("http://127.0.0.1:")


# processes


@pytest.mark.parametrize("send", [signal.SIGTERM, signal.SIGINT])
def test_serve_answers_once_printed_and_stops_on_a_signal(files, spawn, send):
    process = spawn("attested_changes", *files.serve())
    url = process.line()
    assert url.startswith("http://127.0.0.1:")
    assert LeaseServiceClient(url).ended_leases() == []
    assert process.finish(send) == 0
    assert process.out == [f"{url}\n"] and process.err == []


def test_serve_without_sts_refuses_a_plan_with_scopes(files, spawn):
    files.write_plan(target_plan_dict(credentials=[scope_dict()]))
    deployment = Deployment(files, spawn, EMPTY)
    with pytest.raises(Exception) as raised:
        deployment.issue()
    assert raised.value.code == "NO_MINTER"


@pytest.mark.parametrize("send", [signal.SIGTERM, signal.SIGINT])
def test_verify_interval_reports_and_stops_on_a_signal(files, spawn, send):
    deployment = Deployment(files, spawn, DONE)
    args = files.verify(deployment.service_url, deployment.target_url, "--interval", "0.1")
    verifier = spawn("attested_changes", *args)
    lease_id = deployment.issue()
    deployment.client.revoke(lease_id)
    assert verifier.line() == f"{lease_id} incomplete"
    assert verifier.finish(send) == 0
    assert verifier.out == [f"{lease_id} incomplete\n"] and verifier.err == []


def test_verify_interval_keeps_going_while_the_service_is_down(files, spawn):
    url = "http://127.0.0.1:9"
    verifier = spawn("attested_changes", *files.verify(url, url, "--interval", "0.1"))
    for _ in range(100):
        if len(verifier.err) >= 2:
            break
        threading.Event().wait(0.1)
    assert verifier.finish(signal.SIGTERM) == 0
    assert len(verifier.err) >= 2
    assert all("verification round failed" in line for line in verifier.err)


def once(spawn, args: list[str]) -> tuple[int, str, str]:
    process = spawn("attested_changes", *args)
    code = process.finish()
    return code, "".join(process.out), "".join(process.err)


def test_verify_once_exit_codes(files, spawn):
    deployment = Deployment(files, spawn, EMPTY)
    args = files.verify(deployment.service_url, deployment.target_url)
    assert once(spawn, args) == (0, "", "")

    passed = deployment.issue()
    for tool, call_args in STEPS:
        status, body = deployment.call(passed, tool, call_args)
        assert status == 200, body
    assert once(spawn, args) == (0, f"{passed} passed\n", "")

    # The target now satisfies the checks, but no step of this lease ran.
    skipped = deployment.issue()
    deployment.client.revoke(skipped)
    token = deployment.token
    result = once(spawn, args)
    assert result == (1, f"{skipped} incomplete\n", "")

    for process in (deployment.serve, deployment.target):
        process.finish(signal.SIGTERM)
    everything = "".join(
        deployment.serve.out + deployment.serve.err + deployment.target.out + deployment.target.err
    ) + "".join(result[1:])
    assert token not in everything
    assert not any(secret in everything for secret in files.secrets())

    code, out, err = once(spawn, args)  # the service is gone
    assert (code, out) == (2, "")
    one_error(err, "LeaseServiceError")


def test_verify_once_is_2_when_a_lease_cannot_be_verified(files, spawn):
    deployment = Deployment(files, spawn, DONE)
    lease_id = deployment.issue()
    deployment.client.revoke(lease_id)
    assert cli.main(["keygen", str(files.root / "other")]) == 0
    args = files.verify(
        deployment.service_url, deployment.target_url, approver_pub=files.pub("other")
    )
    code, out, err = once(spawn, args)
    assert (code, out) == (2, "")
    one_error(err, f"lease {lease_id}: VerificationError")
    assert not (files.tickets / "CHG-0001.verdicts").exists()


def test_the_entry_point(monkeypatch):
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert project["scripts"] == {"attested-changes": "attested_changes.cli:main"}
    assert callable(cli.main)

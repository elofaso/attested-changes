"""The ``attested-changes`` command: keygen, approve, serve, verify (decision I12).

Enforced: ``approve`` signs only the plan whose hash the approver names; plan text
is shown as escaped ASCII; ``serve`` listens on loopback only; ``verify`` refuses
to start with the approver's or the service's key; no private key or approval
token is printed.

Not enforced: that the three keys are held by different people or machines.
"""

import argparse
import json
import math
import os
import signal
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import NoReturn

from .approval import approve
from .checks import Verdict
from .credentials.aws_sts import BotoSts
from .enforcer import PlanRegistry, _unique_keys
from .evidence import EvidenceStore
from .gate import utc_now
from .hashing import plan_hash
from .keyfiles import generate, load_signer, load_verifier
from .leaseservice import LeaseService
from .leaseservice_http import LeaseServiceClient
from .leaseservice_http import serve as serve_http
from .plan import Plan, PlanError
from .readers import AwsReader, FakeReader
from .signing import Verifier
from .tickets import FileTickets
from .verifier import ChangeVerifier

_READERS = {"fake": FakeReader, "aws": AwsReader}


class CliError(Exception):
    """A command was refused; the message says why."""


def _ascii(text: str) -> str:
    """One line of printable ASCII, whatever the text holds."""
    return "".join(c if " " <= c <= "~" else c.encode("unicode_escape").decode() for c in text)


def fail(error: object, code: int = 1) -> int:
    """One line on stderr, and the exit code."""
    print(f"error: {_ascii(str(error))}", file=sys.stderr, flush=True)
    return code


class Parser(argparse.ArgumentParser):
    """A usage error is one line and exit code 2."""

    def error(self, message: str) -> NoReturn:
        fail(message)
        raise SystemExit(2)


def stop_on_signals() -> Callable[[], bool]:
    """From now on SIGTERM and SIGINT only make the returned function answer True."""
    received: list[int] = []
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda got, frame: received.append(got))
    return lambda: bool(received)


def wait(stopped: Callable[[], bool], seconds: float = math.inf) -> None:
    """Sleep for ``seconds``, or less once ``stopped``."""
    end = time.monotonic() + seconds
    while not stopped() and (left := end - time.monotonic()) > 0:
        time.sleep(min(left, 0.05))


def _interval(text: str) -> float:
    value = float(text)
    if not (math.isfinite(value) and value > 0):
        raise argparse.ArgumentTypeError("must be a positive number of seconds")
    return value


def _load_plan(path: str) -> Plan:
    """The same file ``serve`` accepts (see ``PlanRegistry.load_dir``)."""
    data = json.loads(Path(path).read_bytes(), object_pairs_hook=_unique_keys)
    declared = None
    if type(data) is dict and "plan_hash" in data:
        declared = data.pop("plan_hash")
        if type(declared) is not str:
            raise PlanError("plan_hash: must be a string")
    plan = Plan.from_dict(data)
    if declared is not None and declared != plan_hash(plan):
        raise PlanError("plan_hash: does not match the plan in this file")
    return plan


def _show(plan: Plan) -> None:
    """Everything the hash covers, each value as JSON with only printable ASCII."""
    shown = plan.to_dict()
    print(f"ticket: {json.dumps(shown['ticket'])}")
    print(f"description: {json.dumps(shown['description'])}")
    for label, name in (("step", "steps"), ("check", "checks"), ("scope", "credentials")):
        items = shown.get(name, [])
        if not items:
            print(f"{label}s: none")
        for number, item in enumerate(items, 1):
            print(f"{label} {number}: {json.dumps(item, sort_keys=True)}")
    print(f"hash: {plan_hash(plan)}")


def _write_token(path: str, token: str) -> None:
    """A new file only, mode 0600. A file left half written is removed."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise CliError(f"{path}: already exists; not overwritten") from None
    try:
        with os.fdopen(fd, "w", encoding="ascii") as file:
            file.write(token)
    except BaseException:
        os.unlink(path)
        raise


def _keygen(options: argparse.Namespace) -> int:
    private, public = generate(options.name)
    print(_ascii(f"wrote {private} and {public}"))
    return 0


def _approve(options: argparse.Namespace) -> int:
    plan = _load_plan(options.plan)
    if options.hash is None:
        _show(plan)
        return 0
    # The plan hashed here is the object signed; the file is not read again.
    digest = plan_hash(plan)
    if options.hash != digest:
        raise CliError("the plan's hash differs from --hash; nothing signed")
    token = approve(plan, options.approver, load_signer(options.key), utc_now())
    _write_token(options.out, token)
    print(f"signed: {digest}")
    return 0


def _serve(options: argparse.Namespace) -> int:
    registry = PlanRegistry()
    registry.load_dir(options.plans)
    service = LeaseService(
        registry,
        load_verifier(options.approver_pub),
        load_signer(options.key),
        BotoSts() if options.sts == "aws" else None,
        evidence=EvidenceStore(options.evidence),
        tickets=FileTickets(options.tickets),
        verdict_verifier=load_verifier(options.verifier_pub),
        check_tools=_READERS[options.reader].tools,
    )
    stopped = stop_on_signals()
    server = serve_http(service, port=options.port)
    try:
        print(f"http://127.0.0.1:{server.port}", flush=True)
        wait(stopped)
    finally:
        server.shutdown()
    return 0


def _round(verifier: ChangeVerifier) -> int:
    """Verify what has ended, one line each; returns the ``--once`` exit code."""
    report = verifier.run_once()
    for result in report.results:
        print(_ascii(f"{result.lease_id} {result.verdict.value}"), flush=True)
    for lease_id, error in report.errors.items():
        fail(f"lease {lease_id}: {type(error).__name__}: {error}")
    if report.errors:
        return 2
    return int(any(r.verdict is not Verdict.PASSED for r in report.results))


def _verify(options: argparse.Namespace) -> int:
    signer = load_signer(options.key)
    approver = load_verifier(options.approver_pub)
    service = load_verifier(options.service_pub)
    own = Verifier.from_signer(signer).public_pem()
    for name, other in (("approver", approver), ("service", service)):
        if other.public_pem() == own:
            raise CliError(f"the verifier's key is the {name}'s key; it must be its own")
    if options.reader == "aws":
        reader = AwsReader(None, options.region)
    else:
        # Imported here: that module imports this one.
        from .faketarget_http import HttpFakeReader

        reader = HttpFakeReader(options.reader_url)
    verifier = ChangeVerifier(
        LeaseServiceClient(options.service_url),
        reader,
        FileTickets(options.tickets),
        approver,
        service,
        signer,
    )
    if options.once:
        return _round(verifier)
    stopped = stop_on_signals()
    while not stopped():
        try:
            _round(verifier)
        except Exception as exc:  # reported and tried again
            fail(f"verification round failed: {type(exc).__name__}: {exc}")
        wait(stopped, options.interval)
    return 0


def _parser() -> Parser:
    parser = Parser(prog="attested-changes", allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name: str, run: Callable[[argparse.Namespace], int]) -> argparse.ArgumentParser:
        added = commands.add_parser(name, allow_abbrev=False)
        added.set_defaults(run=run)
        return added

    keygen = command("keygen", _keygen)
    keygen.add_argument("name", metavar="NAME")

    approval = command("approve", _approve)
    approval.add_argument("plan", metavar="PLAN")
    approval.add_argument("--key", required=True)
    approval.add_argument("--approver", required=True)
    approval.add_argument("--hash")
    approval.add_argument("--out")

    serving = command("serve", _serve)
    for name in ("--key", "--approver-pub", "--verifier-pub", "--plans", "--tickets"):
        serving.add_argument(name, required=True)
    serving.add_argument("--evidence", required=True)
    serving.add_argument("--port", type=int, default=0)
    serving.add_argument("--reader", choices=tuple(_READERS), default="fake")
    serving.add_argument("--sts", choices=("none", "aws"), default="none")

    verify = command("verify", _verify)
    for name in ("--key", "--approver-pub", "--service-pub", "--service-url", "--tickets"):
        verify.add_argument(name, required=True)
    verify.add_argument("--reader", choices=tuple(_READERS), required=True)
    verify.add_argument("--reader-url")
    verify.add_argument("--region")
    mode = verify.add_mutually_exclusive_group(required=True)
    mode.add_argument("--once", action="store_true")
    mode.add_argument("--interval", type=_interval)
    return parser


def _check_usage(parser: Parser, options: argparse.Namespace) -> None:
    """The rules between options that argparse does not express."""
    if options.command == "approve" and (options.hash is None) != (options.out is None):
        parser.error("--hash and --out go together")
    if options.command == "verify":
        needed, other = ("reader_url", "region")
        if options.reader == "aws":
            needed, other = other, needed
        if getattr(options, needed) is None or getattr(options, other) is not None:
            flags = [f"--{name.replace('_', '-')}" for name in (needed, other)]
            parser.error(f"--reader {options.reader} takes {flags[0]} and not {flags[1]}")


def main(argv: list[str] | None = None) -> int:
    """Run one command. Errors are one line; usage errors and ``verify`` errors are 2."""
    parser = _parser()
    try:
        options = parser.parse_args(argv)
        _check_usage(parser, options)
    except SystemExit as exc:
        return int(exc.code or 0)
    code = 2 if options.command == "verify" else 1
    try:
        return options.run(options)
    except KeyboardInterrupt:
        return fail("interrupted", code)
    except Exception as exc:
        return fail(exc if isinstance(exc, CliError) else f"{type(exc).__name__}: {exc}", code)

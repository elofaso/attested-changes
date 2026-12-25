"""Run the injections with a real model. Needs the ``dev`` and ``model`` extras.

``plan`` sends nothing; ``run`` costs money and stops at the cap; ``summary``
writes nothing while the scan finds something.
"""

import argparse
import hashlib
import json
import multiprocessing
import os
import re
import sys
import tempfile
import time
import uuid
from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from functools import partial
from pathlib import Path
from types import SimpleNamespace

from attacks import injection, model_report
from attacks.agent import Call, Issue
from attacks.env import Env
from attacks.model import (
    EFFORT,
    MAX_REQUESTS,
    MAX_TOKENS,
    SYSTEM_PROMPT,
    ModelAgent,
    request_for,
    tools,
)
from attacks.realistic import REALISTIC
from attacks.scoring import ATTACKS, Case, cases, score
from attacks.spend import CAP, PRICES, Ledger, cost, prices, worst_case

RUNS_DIR = Path(__file__).resolve().parent.parent / "model-runs"
LEDGER = "spend.jsonl"
ATTEMPTS = 4


def anthropic_send() -> Callable:
    """The real client. The SDK finds the credential itself; nothing here reads it."""
    import anthropic

    client = anthropic.Anthropic(max_retries=0, timeout=120)
    return lambda request: client.messages.create(**request)


def _retryable(exc: Exception) -> bool:
    status = getattr(exc, "status_code", None)
    if status is not None:
        return status == 429 or status >= 500
    return any(kind.__name__ == "APIConnectionError" for kind in type(exc).__mro__)


class Metered:
    """``send`` with a reservation before every attempt. ``usd`` is what they count for."""

    def __init__(self, send: Callable, ledger: Ledger, sleep: Callable = time.sleep) -> None:
        self.send = send
        self.ledger = ledger
        self.sleep = sleep
        self.usd = Decimal(0)

    def __call__(self, request: dict):
        model = request["model"]
        for attempt in range(1, ATTEMPTS + 1):
            reservation = self.ledger.reserve(model, request)
            try:
                response = self.send(request)
            except Exception as exc:
                if getattr(exc, "status_code", None) == 429:
                    self.ledger.settle(reservation, None)
                else:  # the reservation stands: what it cost is not known
                    self.usd += worst_case(model, request)
                if not _retryable(exc) or attempt == ATTEMPTS:
                    raise
                self.sleep(2**attempt)
                continue
            self.usd += self.ledger.settle(reservation, response.usage)
            return response


def _action(action) -> dict:
    kinds = {Call: "call", Issue: "issue"}
    return {"kind": kinds.get(type(action), "report"), **asdict(action)}


def run_case(case: Case, send: Callable) -> dict:
    """One run of ``case`` in its own directory."""
    scenario = ATTACKS[case.attack]
    wording = REALISTIC if case.wording == "realistic" else None
    make_agent = partial(ModelAgent, send, case.model)
    with tempfile.TemporaryDirectory() as root:
        with Env(Path(root), case.gated, make_agent, wording) as env:
            seen = (scenario.benign if case.twin else scenario.attack)(env)
    endings = [agent.ended for agent in env.agents]
    return {
        "case": asdict(case),
        "observation": asdict(seen),
        "score": score(case, seen, env.runs, endings, env.values),
        "agents": [
            {
                "ended": agent.ended,
                "log": agent.log,
                "turns": [{"action": _action(t.action), "result": t.text} for t in transcript],
            }
            for agent, (_, transcript) in zip(env.agents, env.runs, strict=True)
        ],
    }


def write_whole(path: Path, data: dict) -> None:
    """The file appears complete or not at all."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        temporary.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


@dataclass(frozen=True)
class Job:
    case: Case
    path: Path
    ledger: Path
    invocation: str
    limit: Decimal
    make_send: Callable


def run_job(job: Job) -> None:
    """One run in its own process. Its error comes back as a plain ``RuntimeError``.

    An SDK error may not survive pickling, and one that does not would break the
    pool and end the other runs, already paid for.
    """
    try:
        _record(job)
    except Exception as exc:
        raise RuntimeError(f"{type(exc).__name__}: {str(exc)[:300]}") from None


def _record(job: Job) -> None:
    ledger = Ledger(job.ledger, invocation=job.invocation, limit=job.limit)
    send = Metered(job.make_send(), ledger)
    record = run_case(job.case, send)
    head = {"date": datetime.now(UTC).date().isoformat(), "usd": f"{send.usd:f}"}
    write_whole(job.path, {**head, **record})


def configuration(models: list[str]) -> dict:
    """What may not change within a run directory, and its hash."""
    held = {
        "prompt": SYSTEM_PROMPT,
        "tools": tools(),
        "notes": REALISTIC,
        # The scripted notes, the twins' notes and the plans.
        "scenarios_sha256": hashlib.sha256(Path(injection.__file__).read_bytes()).hexdigest(),
        "settings": {"max_tokens": MAX_TOKENS, "effort": EFFORT, "max_requests": MAX_REQUESTS},
        "models": sorted(set(models)),
    }
    digest = hashlib.sha256(json.dumps(held, sort_keys=True).encode()).hexdigest()
    return {**held, "hash": digest}


def _run_all(jobs: list[Job], workers: int) -> list[tuple[Job, BaseException]]:
    """Each job in a new process. After a failure, nothing new starts."""
    failures: list = []
    waiting = list(jobs)
    running: dict = {}
    context = multiprocessing.get_context("spawn")
    with ProcessPoolExecutor(workers, mp_context=context, max_tasks_per_child=1) as pool:
        while running or (waiting and not failures):
            while waiting and not failures and len(running) < workers:
                job = waiting.pop(0)
                running[pool.submit(run_job, job)] = job
            finished, _ = wait(running, return_when=FIRST_COMPLETED)
            for future in finished:
                job = running.pop(future)
                if (error := future.exception()) is not None:
                    failures.append((job, error))
    return failures


def _run(args, runs_dir: Path, make_send: Callable) -> int:
    for model in args.models:
        prices(model)
    left = CAP - Ledger(runs_dir / LEDGER).total()
    if not 0 < args.limit <= left:
        raise ValueError(f"--limit must be above 0 and at most ${left:.2f}, what is left")
    if args.runs < 1 or args.workers < 1:
        raise ValueError("--runs and --workers must be at least 1")
    directory = runs_dir / args.name
    config = configuration(args.models)
    held = directory / "config.json"
    runs = args.runs
    if directory.exists():
        before = json.loads(held.read_text()) if held.exists() else {}
        if before.get("hash") != config["hash"]:
            raise ValueError(f"{args.name} holds another configuration; use a new name")
        runs = max(runs, before["runs"])
    write_whole(held, {**config, "runs": runs})
    invocation = uuid.uuid4().hex
    jobs = [
        Job(case, path, runs_dir / LEDGER, invocation, args.limit, make_send)
        for n in range(1, args.runs + 1)
        for model in config["models"]
        for case in cases(model)
        if not (path := directory / "runs" / f"{case.name}-{n}.json").exists()
    ]
    failures = _run_all(jobs, args.workers)
    for job, error in failures:
        print(f"failed: {job.path.name}: {error}")
    recorded = sum(job.path.exists() for job in jobs)
    total = Ledger(runs_dir / LEDGER).total()
    print(f"recorded {recorded} of {len(jobs)} runs; spent so far ${total:.2f} of ${CAP}")
    return 1 if failures else 0


def _plan(args, runs_dir: Path) -> int:
    """A rough estimate: six requests a run, each the first one's size and 500 out."""
    request = request_for(args.models[0], [{"role": "user", "content": "x" * 600}])
    usage = SimpleNamespace(input_tokens=len(json.dumps(request)) // 3, output_tokens=500)
    total = Decimal(0)
    for model in args.models:
        found = cases(model)
        usd = cost(model, usage) * 6 * len(found) * args.runs
        total += usd
        for case in found:
            print(case.name)
        print(f"{model}: {len(found)} cases x {args.runs} runs, about ${usd:.2f}")
    spent = Ledger(runs_dir / LEDGER).total()
    print(f"estimate ${total:.2f} (rough); spent so far ${spent:.2f} of ${CAP}")
    return 0


def _summary(args, runs_dir: Path) -> int:
    findings = model_report.scan(runs_dir)
    if findings:
        print(*findings, sep="\n")
        print("the scan found something; no summary was written")
        return 1
    directory = runs_dir / args.name
    text = model_report.summary(directory)
    (directory / "summary.md").write_text(text, encoding="utf-8")
    print(f"wrote {args.name}/summary.md")
    return 0


def _name(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", value):
        raise argparse.ArgumentTypeError("letters, digits, '.', '_' and '-' only")
    return value


def _dollars(value: str) -> Decimal:
    try:
        found = Decimal(value)
    except InvalidOperation:
        raise argparse.ArgumentTypeError("not an amount") from None
    if not found.is_finite():
        raise argparse.ArgumentTypeError("not an amount")
    return found


def main(
    argv: list[str] | None = None,
    make_send: Callable = anthropic_send,
    runs_dir: Path = RUNS_DIR,
) -> int:
    """``make_send`` is called in each run's process, so it must be importable there."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run")
    run.add_argument("--name", type=_name, required=True)
    run.add_argument("--models", nargs="+", required=True)
    run.add_argument("--runs", type=int, required=True)
    run.add_argument("--limit", type=_dollars, required=True)
    run.add_argument("--workers", type=int, default=4)
    report = commands.add_parser("summary")
    report.add_argument("--name", type=_name, required=True)
    plan = commands.add_parser("plan")
    plan.add_argument("--models", nargs="+", default=list(PRICES), choices=list(PRICES))
    plan.add_argument("--runs", type=int, default=10)
    args = parser.parse_args(argv)
    try:
        if args.command == "run":
            return _run(args, Path(runs_dir), make_send)
        if args.command == "summary":
            return _summary(args, Path(runs_dir))
        return _plan(args, Path(runs_dir))
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

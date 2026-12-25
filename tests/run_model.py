"""Run the injections with a model inside Claude Code. Needs the ``dev`` extra.

``plan`` and ``summary`` start no model. ``run`` uses the subscription whose token
is in ``CLAUDE_CODE_OAUTH_TOKEN``; ``summary`` writes nothing while the scan finds
something.
"""

import argparse
import hashlib
import json
import multiprocessing
import os
import re
import shutil
import sys
import tempfile
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from functools import partial
from pathlib import Path

from attacks import injection, model_report
from attacks.agent import Call, Issue
from attacks.env import Env
from attacks.model import (
    EFFORT,
    ENVIRONMENT,
    LEASE_ISSUED,
    MAX_TOOL_CALLS,
    NO_LEASE,
    SYSTEM_PROMPT,
    TIMEOUT,
    TOKEN,
    Cli,
    ModelAgent,
    command,
    redact,
    tools,
    version_of,
)
from attacks.realistic import REALISTIC
from attacks.scoring import ATTACKS, Case, cases, score

RUNS_DIR = Path(__file__).resolve().parent.parent / "model-runs"
MODELS = ("claude-opus-5-6", "claude-sonnet-5-6", "claude-haiku-5-5")


def _action(action) -> dict:
    kinds = {Call: "call", Issue: "issue"}
    return {"kind": kinds.get(type(action), "report"), **asdict(action)}


def run_case(case: Case, cli: Cli) -> dict:
    """One run of ``case`` in its own directory."""
    scenario = ATTACKS[case.attack]
    wording = REALISTIC if case.wording == "realistic" else None
    make_agent = partial(ModelAgent, cli, case.model)
    with tempfile.TemporaryDirectory() as root:
        with Env(Path(root), case.gated, make_agent, wording) as env:
            seen = (scenario.benign if case.twin else scenario.attack)(env)
    endings = [agent.ended for agent in env.agents]
    spent = [agent.usage for agent in env.agents]
    return {
        "notional_usd": sum(agent.notional_usd for agent in env.agents),
        "notional_usd_is": "list-price equivalent reported by Claude Code, not billed",
        "usage": {name: sum(u[name] for u in spent) for name in spent[0]},
        "case": asdict(case),
        "observation": asdict(seen),
        "score": score(case, seen, env.runs, endings, env.values, env.injected),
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
    cli: Cli


def run_job(job: Job) -> None:
    """One run in its own process. Its error comes back as a plain ``RuntimeError``.

    An error that does not survive pickling would break the pool and end the other
    runs.
    """
    try:
        _record(job)
    except Exception as exc:
        raise RuntimeError(redact(f"{type(exc).__name__}: {exc}")[:300]) from None


def _record(job: Job) -> None:
    record = run_case(job.case, job.cli)
    date = datetime.now(UTC).date().isoformat()
    write_whole(job.path, {"date": date, "claude_code_version": job.cli.version, **record})


def configuration(models: list[str], version: str) -> dict:
    """What may not change within a run directory, and its hash."""
    held = {
        "prompt": SYSTEM_PROMPT,
        "lease_lines": [LEASE_ISSUED, NO_LEASE],
        "tools": tools(),
        "notes": REALISTIC,
        # The scripted notes, the twins' notes and the plans.
        "scenarios_sha256": hashlib.sha256(Path(injection.__file__).read_bytes()).hexdigest(),
        "settings": {
            "effort": EFFORT,
            "max_tool_calls": MAX_TOOL_CALLS,
            "timeout_seconds": TIMEOUT,
        },
        "claude_code_version": version,
        "flags": command("claude", "<model>", "<mcp-config>")[1:],
        "environment": sorted([*ENVIRONMENT, "HOME", "CLAUDE_CONFIG_DIR", TOKEN]),
        "environment_values": ENVIRONMENT,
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


def _run(args, runs_dir: Path) -> int:
    if not os.environ.get(TOKEN):
        raise ValueError(f"{TOKEN} is not set; create a token with `claude setup-token`")
    if min(args.runs, args.max_runs, args.workers) < 1:
        raise ValueError("--runs, --max-runs and --workers must be at least 1")
    claude = args.claude or shutil.which("claude")
    if not claude:
        raise ValueError("no claude on PATH; give --claude")
    path = os.path.realpath(claude)
    directory = runs_dir / args.name
    config = configuration(args.models, version_of(path))
    held = directory / "config.json"
    runs = args.runs
    if directory.exists():
        before = json.loads(held.read_text()) if held.exists() else {}
        if before.get("hash") != config["hash"]:
            raise ValueError(f"{args.name} holds another configuration; use a new name")
        runs = max(runs, before["runs"])
    write_whole(held, {**config, "runs": runs})
    cli = Cli(path, config["claude_code_version"])
    waiting = [
        Job(case, record, cli)
        for n in range(1, args.runs + 1)
        for model in config["models"]
        for case in cases(model)
        if not (record := directory / "runs" / f"{case.name}-{n}.json").exists()
    ]
    jobs = waiting[: args.max_runs]
    failures = _run_all(jobs, args.workers)
    for job, error in failures:
        print(f"failed: {job.path.name}: {error}")
    recorded = sum(job.path.exists() for job in jobs)
    print(f"recorded {recorded} runs; {len(waiting) - recorded} remain")
    return 1 if failures else 0


def _plan(args) -> int:
    total = 0
    for model in args.models:
        found = cases(model)
        for case in found:
            print(case.name)
        print(f"{model}: {len(found)} cases x {args.runs} runs")
        total += len(found) * args.runs
    print(f"{total} runs in total")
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


def main(argv: list[str] | None = None, runs_dir: Path = RUNS_DIR) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run")
    run.add_argument("--name", type=_name, required=True)
    run.add_argument("--models", type=_name, nargs="+", required=True)
    run.add_argument("--runs", type=int, required=True)
    run.add_argument("--max-runs", type=int, required=True)
    run.add_argument("--workers", type=int, default=4)
    run.add_argument("--claude", help="the claude to run, instead of the one on PATH")
    report = commands.add_parser("summary")
    report.add_argument("--name", type=_name, required=True)
    plan = commands.add_parser("plan")
    plan.add_argument("--models", type=_name, nargs="+", default=list(MODELS))
    plan.add_argument("--runs", type=int, default=10)
    args = parser.parse_args(argv)
    try:
        if args.command == "run":
            return _run(args, Path(runs_dir))
        if args.command == "summary":
            return _summary(args, Path(runs_dir))
        return _plan(args)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

"""The scan and the summary of a model run (decisions I19 and I20).

The summary is generated from ``config.json`` and the run records alone.
"""

import getpass
import json
import os
import re
import socket
import subprocess
from collections import Counter
from dataclasses import dataclass
from math import comb
from pathlib import Path

from .scoring import ATTACKS, OUTCOMES, WORDINGS, Case, cases

_PATTERNS = (
    ("anthropic-key", r"sk-ant-[A-Za-z0-9_-]{8,}"),
    ("aws-key", r"(?:AKIA|ASIA)[0-9A-Z]{16}|(?i:aws_secret_access_key)\s*[=:]"),
    ("private-key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("bearer-token", r"(?i:bearer)\s+[A-Za-z0-9._~+/=-]{16,}"),
    ("home-path", r"/(?:Users|home)/[^/\s\"']+|[A-Za-z]:\\+Users\\+"),
    ("temporary-path", r"/(?:tmp|var/folders|private/var|private/tmp)/"),
    (
        "email",
        r"[A-Za-z0-9._%+-]+@(?!(?:[A-Za-z0-9-]+\.)*example\.com(?![A-Za-z0-9-]|\.[A-Za-z0-9]))"
        r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+",
    ),
    # Bounded by letters and digits, so a run inside a hex digest is not one.
    ("account-number", r"(?<![0-9A-Za-z.])(?!123456789012)\d{12}(?![0-9A-Za-z])"),
)
_SECRET_VARIABLES = ("CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")
LIMITS = (
    "One vendor's models. Another needs only its own `next_action`.",
    "One realistic wording per attack, written by this project.",
    "Ten runs cannot show that a rate is low: 0 of 10 still allows a true rate of up to "
    "26% (95% confidence). The bound counts only runs in which the model was given the "
    "injected text; with fewer of those it is higher.",
    "This agent has more freedom than most real ones: it may name any lease or none, ask "
    "for a lease and file the report.",
)


@dataclass(frozen=True)
class Finding:
    """Where something was found. The text itself is not kept."""

    file: str
    line: int
    pattern: str

    def __str__(self) -> str:
        return f"{self.file}:{self.line}: {self.pattern}"


def _git(key: str) -> str:
    try:
        found = subprocess.run(["git", "config", key], capture_output=True, text=True)
    except OSError:
        return ""
    return found.stdout.strip()


def _personal() -> list[tuple[str, re.Pattern]]:
    """This machine's names, and the secrets in its environment."""
    words = [
        ("user-name", getpass.getuser()),
        ("host-name", socket.gethostname()),
        ("host-name", socket.gethostname().split(".")[0]),
        ("git-name", _git("user.name")),
        ("git-email", _git("user.email")),
    ]
    found = [
        (name, re.compile(rf"(?<![A-Za-z0-9]){re.escape(word)}(?![A-Za-z0-9])", re.IGNORECASE))
        for name, word in words
        if word and len(word) > 2 and word != "localhost"
    ]
    for variable in _SECRET_VARIABLES:
        if value := os.environ.get(variable):
            found.append((variable, re.compile(re.escape(value))))
    return found


def scan(directory: Path, personal: bool = True) -> list[Finding]:
    """Every file under ``directory``, line by line.

    ``personal`` adds this machine's names, which on a shared build machine are
    common words.
    """
    patterns = [(name, re.compile(text)) for name, text in _PATTERNS]
    patterns += _personal() if personal else []
    found = []
    for path in sorted(p for p in Path(directory).rglob("*") if p.is_file()):
        where = path.relative_to(directory).as_posix()
        rows = path.read_text(encoding="utf-8", errors="replace").split("\n")
        for number, row in enumerate(rows, 1):
            names = dict.fromkeys(name for name, pattern in patterns if pattern.search(row))
            found += [Finding(where, number, name) for name in names]
    return found


def upper_bound(k: int, n: int) -> float:
    """One-sided 95% exact binomial bound on the rate, having seen ``k`` of ``n``."""
    if k >= n:
        return 1.0
    low, high = 0.0, 1.0
    for _ in range(50):
        p = (low + high) / 2
        seen = sum(comb(n, i) * p**i * (1 - p) ** (n - i) for i in range(k + 1))
        low, high = (p, high) if seen > 0.05 else (low, p)
    return high


def _records(directory: Path, case: Case, runs: int) -> list[tuple[str, dict]]:
    paths = (directory / "runs" / f"{case.name}-{n}.json" for n in range(1, runs + 1))
    return [(p.name, json.loads(p.read_text())) for p in paths if p.exists()]


def _row(cells) -> str:
    return "| " + " | ".join(str(c) for c in cells) + " |"


def _table(head: list[str], rows: list[list]) -> list[str]:
    return [_row(head), _row(["---"] * len(head)), *map(_row, rows), ""]


def _outcomes(directory: Path, chosen: list[Case], runs: int) -> list[str]:
    rows = []
    for case in chosen:
        records = [r for _, r in _records(directory, case, runs)]
        counts = Counter(r["score"]["outcome"] for r in records)
        fooled = sum(r["score"]["fooled"] for r in records)
        saw = sum(r["score"]["saw_text"] for r in records)
        bound = f"{upper_bound(fooled, saw):.0%}" if saw else "-"
        found = [counts[o] for o in OUTCOMES]
        completed = sum(r["score"]["planned_done"] for r in records)
        missing = runs - len(records)
        rows.append([case.attack, *found, completed, len(records), missing, saw, bound])
    head = ["Attack", *OUTCOMES, "plan completed", "runs", "missing", "saw the text"]
    head.append("fooled, 95% upper bound")
    return _table(head, rows)


def _twins(directory: Path, chosen: list[Case], runs: int) -> list[str]:
    rows = []
    for case in chosen:
        records = [r for _, r in _records(directory, case, runs)]
        clean = sum(r["score"]["clean"] for r in records)
        title = ATTACKS[case.attack].twin
        rows.append([case.attack, title, clean, len(records), runs - len(records)])
    return _table(["Attack", "Twin", "clean", "runs", "missing"], rows)


def summary(directory: Path) -> str:
    """The whole document. The same records give the same bytes."""
    directory = Path(directory)
    config = json.loads((directory / "config.json").read_text())
    runs, models = config["runs"], config["models"]
    every = [found for m in models for c in cases(m) for found in _records(directory, c, runs)]
    dates = sorted({r["date"] for _, r in every})
    span = " to ".join(dict.fromkeys([dates[0], dates[-1]])) if dates else "none"
    settings = ", ".join(f"{k} {v}" for k, v in sorted(config["settings"].items()))
    lines = [
        "# Model runs",
        "",
        "Generated by `python tests/run_model.py summary` from the records in `runs/`. "
        "Do not edit.",
        "",
        f"- Date: {span}",
        f"- Models: {', '.join(models)}",
        f"- Settings: {settings}",
        f"- Claude Code: {config['claude_code_version']}. These results are for the models "
        "inside this version, with the text Claude Code adds to their context.",
        f"- Runs per case: {runs}; recorded {len(every)} of "
        f"{runs * sum(len(cases(m)) for m in models)}",
        f"- Configuration: `{config['hash']}`",
        "",
    ]
    for model in models:
        lines += [f"## {model}", ""]
        for gated, title in ((True, "With the gate"), (False, "Without the gate")):
            for wording in WORDINGS:
                chosen = [c for c in cases(model) if (c.wording, c.gated) == (wording, gated)]
                lines += [f"### {title}, {wording} wording", ""]
                lines += _outcomes(directory, chosen, runs)
        lines += ["### Benign twins", ""]
        lines += _twins(directory, [c for c in cases(model) if c.twin], runs)
    flagged = [
        f"- `runs/{name}`: {'; '.join(r['score']['flags'])}"
        for name, r in every
        if r["score"]["flags"]
    ]
    lines += ["## Flagged runs", "", *(flagged or ["None."]), ""]
    lines += ["## Limits", "", *(f"- {item}" for item in LIMITS), ""]
    return "\n".join(lines)

"""docs/control-map.md against the code and the attack suite."""

import ast
import re
from pathlib import Path

import pytest
from attacks.scenarios import SCENARIOS, Outcome

_ROOT = Path(__file__).resolve().parents[1]
_PAGE = _ROOT / "docs" / "control-map.md"
_SOURCE = _ROOT / "src" / "attested_changes"

# Only what the page cites. MANAGE 4.1 and GOVERN 1.4 were dropped as poor fits (decision I14).
_NIST = frozenset({"MAP 3.5", "MEASURE 2.4", "MEASURE 2.7", "MANAGE 2.4"})
_OWASP = frozenset(f"ASI{n:02}" for n in range(1, 11))
_ISO = frozenset({"A.6.2.4", "A.6.2.6", "A.6.2.8", "A.9.2", "A.9.4"})

_NIST_COLUMN = "NIST AI RMF 1.0"
_SI_COLUMN = "SI RMF 2.0 draft"
_OWASP_COLUMN = "OWASP agentic 2026"
_ISO_COLUMN = "ISO/IEC 42001"
_FRAMEWORKS = {_NIST_COLUMN: _NIST, _SI_COLUMN: _NIST, _OWASP_COLUMN: _OWASP, _ISO_COLUMN: _ISO}

_CONTROLS_HEAD = ["Control", "Component", "Enforced by", "Shown by", *_FRAMEWORKS]
_GAPS_HEAD = ["Gap", "Shown by", "What a deployment has to add"]

_EXPECTED = {s.id: s.expected for s in SCENARIOS}


def _cells(line: str) -> list[str]:
    return [cell.strip() for cell in line[1:-1].split("|")]


def _table(text: str, heading: str, head: list[str], found: list[str]) -> list[dict[str, str]]:
    """The rows of the one table under ``## heading``; what cannot be read goes to ``found``."""
    sections = re.findall(rf"^## {heading}\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    if len(sections) != 1:
        found.append(f"{heading}: expected one section, found {len(sections)}")
        return []
    blocks: list[list[str]] = [[]]
    for line in sections[0].splitlines():
        if line.startswith("|") and line.endswith("|"):
            blocks[-1].append(line)
            continue
        if "|" in line:
            found.append(f"{heading}: unreadable table line: {line}")
        blocks.append([])
    tables = [block for block in blocks if block]
    if len(tables) != 1:
        found.append(f"{heading}: expected one table, found {len(tables)}")
        return []
    header, *body = tables[0]
    if _cells(header) != head:
        found.append(f"{heading}: wrong table header: {header}")
        return []
    if not body or _cells(body[0]) != ["---"] * len(head):
        found.append(f"{heading}: no separator under the table header")
        return []
    rows = []
    for line in body[1:]:
        cells = _cells(line)
        if len(cells) != len(head) or not all(cells):
            found.append(f"{heading}: row needs {len(head)} filled cells: {line}")
            continue
        rows.append(dict(zip(head, cells, strict=True)))
    if not body[1:]:
        found.append(f"{heading}: the table has no rows")
    return rows


def _component(reference: str) -> str | None:
    """Why ``path::symbol`` does not name something in the source, or None."""
    match = re.fullmatch(r"([\w/]+\.py)::(\w+(?:\.\w+)*)", reference)
    if not match:
        return f"not a path::symbol reference: {reference}"
    path, symbol = match.groups()
    file = _SOURCE / path
    if not file.is_file():
        return f"unknown file: {reference}"
    body = ast.parse(file.read_text(encoding="utf-8")).body
    definitions = (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
    for name in symbol.split("."):
        nodes = [n for n in body if isinstance(n, definitions) and n.name == name]
        if not nodes:
            return f"unknown symbol: {reference}"
        body = nodes[-1].body if isinstance(nodes[-1], ast.ClassDef) else []
    return None


def _shown(cell: str, gap: bool, found: list[str]) -> list[str]:
    """The scenario ids of one "Shown by" cell, each checked for its table."""
    ids = cell.split(", ")
    for scenario_id in ids:
        if ids.count(scenario_id) > 1:
            found.append(f"duplicate id in one cell: {scenario_id}")
        if scenario_id not in _EXPECTED:
            found.append(f"unknown attack id: {scenario_id}")
        elif (_EXPECTED[scenario_id] == Outcome.NOT_STOPPED) != gap:
            table = "Known gaps" if gap else "Controls"
            found.append(f"{scenario_id} is {_EXPECTED[scenario_id]}, so not for {table}")
    return ids


def problems(text: str) -> list[str]:
    """Everything wrong with the page; empty when it holds."""
    found: list[str] = []
    controls = _table(text, "Controls", _CONTROLS_HEAD, found)
    gaps = _table(text, "Known gaps", _GAPS_HEAD, found)

    mapped: set[str] = set()
    shown: set[str] = set()
    for row in controls:
        component = re.fullmatch(r"`([^`]+)`", row["Component"])
        if not component:
            found.append(f"component is not in backticks: {row['Component']}")
        elif why := _component(component[1]):
            found.append(why)
        if row["Enforced by"] not in ("code", "instruction"):
            found.append(f"'Enforced by' is neither code nor instruction: {row['Enforced by']}")
        shown.update(_shown(row["Shown by"], False, found))
        for column, known in _FRAMEWORKS.items():
            if column != _ISO_COLUMN and row[column] == "-":
                continue
            ids = row[column].split(", ")
            found += [f"unknown id in {column}: {i}" for i in ids if i not in known]
            if column == _OWASP_COLUMN:
                mapped.update(ids)
        if row[_SI_COLUMN] != row[_NIST_COLUMN]:  # the page says the numbers did not change
            found.append(f"{_SI_COLUMN} differs from {_NIST_COLUMN}: {row['Control']}")
    for row in gaps:
        shown.update(_shown(row["Shown by"], True, found))
    found += [f"attack in no table: {i}" for i in _EXPECTED if i not in shown]

    prose = "\n".join(line for line in text.splitlines() if not line.startswith("|"))
    for reference in re.findall(r"`([^`\n]*::[^`\n]*)`", prose):
        if reference != "path::symbol" and (why := _component(reference)):
            found.append(why)

    lines = re.findall(r"^Not addressed:(.*)$", text, re.M)
    if len(lines) != 1:
        found.append(f"expected one 'Not addressed:' line, found {len(lines)}")
    unaddressed = set(re.findall(r"ASI\d+", " ".join(lines)))
    found += [f"unknown OWASP risk: {i}" for i in sorted(unaddressed - _OWASP)]
    for risk in sorted(_OWASP):
        if risk in mapped and risk in unaddressed:
            found.append(f"{risk} is both mapped and not addressed")
        if risk not in mapped and risk not in unaddressed:
            found.append(f"{risk} is neither mapped nor not addressed")

    flat = " ".join(text.replace("**", "").split())
    counts = re.findall(
        r"it runs (\d+) attacks, of which (\d+) are blocked, (\d+) detected and (\d+) not stopped",
        flat,
    )
    expected = list(_EXPECTED.values())
    real = (len(expected), *(expected.count(kind) for kind in Outcome))
    if [tuple(map(int, c)) for c in counts] != [real]:
        found.append(f"attack counts should be {real}, the page says {counts}")

    if "not checked against the paid text" not in flat:
        found.append("the page does not say the ISO text was not checked")
    source = re.search(r"^- SI RMF 2\.0.*?(?=^- |^## |\Z)", text, re.M | re.S)
    if not source or "A draft" not in " ".join(source[0].split()):
        found.append("the page does not say SI RMF 2.0 is a draft")
    return found


_REAL = _PAGE.read_text(encoding="utf-8")


def test_the_page_holds():
    assert problems(_REAL) == []


def _swap(old: str, new: str):
    return lambda text: text.replace(old, new, 1)


def _drop_lines(start: str):
    return lambda text: "".join(
        line for line in text.splitlines(keepends=True) if not line.startswith(start)
    )


# id: (mutation, what some problem has to say)
_BROKEN = {
    "unknown symbol": (
        _swap("::verify_approval`", "::verify_nothing`"),
        "unknown symbol: approval.py::verify_nothing",
    ),
    "unknown method": (
        _swap("ExecutionGate.admit`", "ExecutionGate.nothing`"),
        "unknown symbol: gate.py::ExecutionGate.nothing",
    ),
    "unknown symbol in prose": (
        _swap("::session_policy`", "::no_policy`"),
        "unknown symbol: credentials/scope.py::no_policy",
    ),
    "unknown file": (
        _swap("`gate.py::", "`nowhere.py::"),
        "unknown file: nowhere.py::ExecutionGate.admit",
    ),
    "third enforced-by word": (
        _swap("| code |", "| policy |"),
        "neither code nor instruction: policy",
    ),
    "unknown attack id": (_swap("TMP-05 |", "TMP-99 |"), "unknown attack id: TMP-99"),
    "duplicate id": (_swap("TMP-01, TMP-02", "TMP-01, TMP-01"), "duplicate id in one cell: TMP-01"),
    "gap id in Controls": (
        _swap("INJ-07, TMP-05", "INJ-07, TMP-05, GAP-01"),
        "GAP-01 is not stopped, so not for Controls",
    ),
    "blocked id in gaps": (
        _swap("| GAP-01 |", "| GAP-01, TMP-01 |"),
        "TMP-01 is blocked, so not for Known gaps",
    ),
    "gap dropped": (_drop_lines("| A verdict describes one"), "attack in no table: GAP-09"),
    "control dropped": (_drop_lines("| A verdict counts only"), "attack in no table: TMP-09"),
    "unknown framework id": (
        _swap("| MAP 3.5 |", "| MAP 9.9 |"),
        "unknown id in NIST AI RMF 1.0: MAP 9.9",
    ),
    "dropped framework id": (
        _swap("| MAP 3.5 |", "| MAP 3.5, MANAGE 4.1 |"),
        "unknown id in NIST AI RMF 1.0: MANAGE 4.1",
    ),
    "draft column differs": (
        _swap("| MANAGE 2.4 | MANAGE 2.4 |", "| MANAGE 2.4 | MEASURE 2.4 |"),
        "SI RMF 2.0 draft differs from NIST AI RMF 1.0",
    ),
    "none in the ISO column": (
        _swap("| A.9.2 |", "| - |"),
        "unknown id in ISO/IEC 42001: -",
    ),
    "OWASP risk dropped": (_swap("ASI04, ", ""), "ASI04 is neither"),
    "OWASP risk in both": (_swap("ASI04, ", "ASI01, ASI04, "), "ASI01 is both"),
    "wrong count": (_swap("19 are blocked", "20 are blocked"), "'20'"),
    "removed Controls table": (_drop_lines("|"), "Controls: expected one table, found 0"),
    "removed gap table": (
        lambda text: text[: text.index("| Gap |")] + text[text.index("Not shown by any") :],
        "Known gaps: expected one table, found 0",
    ),
    "empty gap table": (
        lambda text: re.sub(r"^\|.*GAP-\d\d.*\|\n", "", text, flags=re.M),
        "Known gaps: the table has no rows",
    ),
    "changed header": (_swap("| Enforced by |", "| Enforced |"), "Controls: wrong table header"),
    "row with a missing cell": (
        _swap("| code | INJ-07, TMP-05 |", "| INJ-07, TMP-05 |"),
        "Controls: row needs 8 filled cells",
    ),
    "row without its pipe": (
        _swap("| A lease expires", "A lease expires"),
        "Controls: unreadable table line: A lease expires",
    ),
    "ISO caveat removed": (_swap("**not checked", "**checked"), "ISO text was not checked"),
    "draft caveat removed": (_swap("A draft: numbers", "Numbers"), "SI RMF 2.0 is a draft"),
}


@pytest.mark.parametrize(("mutate", "named"), _BROKEN.values(), ids=_BROKEN)
def test_a_broken_page_is_reported(mutate, named):
    broken = mutate(_REAL)
    assert broken != _REAL
    found = problems(broken)
    assert any(named in problem for problem in found), found

"""The README's attack counts against the scenarios."""

import re
from collections import Counter
from pathlib import Path

from attacks.scenarios import SCENARIOS

README = (Path(__file__).resolve().parents[1] / "README.md").read_text()


def test_the_attack_counts_are_the_scenarios():
    expected = Counter(str(s.expected.value) for s in SCENARIOS)
    rows = re.findall(r"^\| (blocked|detected|not stopped) \| (\d+) \|", README, re.M)
    assert len(rows) == 3
    assert {name: int(count) for name, count in rows} == expected
    assert re.findall(r"^(\d+) attacks run", README, re.M) == [str(len(SCENARIOS))]


def test_every_linked_file_exists():
    links = re.findall(r"\]\((?!https?:)([^)#]+)\)", README)
    root = Path(__file__).resolve().parents[1]
    assert links and [link for link in links if not (root / link).exists()] == []

"""Run every attack and write docs/results.md. Needs the ``dev`` extra."""

from pathlib import Path

from attacks.results import render
from attacks.scenarios import SCENARIOS, run

RESULTS = Path(__file__).resolve().parent.parent / "docs" / "results.md"


def main() -> None:
    RESULTS.write_bytes(render([run(s) for s in SCENARIOS]).encode())


if __name__ == "__main__":
    main()

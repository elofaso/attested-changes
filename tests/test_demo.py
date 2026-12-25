"""The demo runs, prints its transcript and fails when an outcome differs."""

import json
import os
import re
import signal
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "examples" / "demo"
TRANSCRIPT = DEMO / "transcript.txt"
TIMEOUT = 60


class Run:
    """The demo in its own process group and temporary directory."""

    def __init__(self, tmp_path: Path, change: str | None = None) -> None:
        """``change`` is run on the imported ``run`` module before ``main``."""
        self.tmp = tmp_path / "tmp"
        self.tmp.mkdir()
        command = [sys.executable, str(DEMO / "run.py")]
        if change is not None:
            script = tmp_path / "changed.py"
            script.write_text(
                f"import sys\nsys.path.insert(0, {str(DEMO)!r})\nimport run\n"
                f"{change}\nsys.exit(run.main())\n"
            )
            command = [sys.executable, str(script)]
        self.popen = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env={**os.environ, "TMPDIR": str(self.tmp)},
            start_new_session=True,
        )

    def finish(self) -> tuple[int, str, str]:
        """Wait, then require that no child and no temporary directory is left."""
        try:
            out, err = self.popen.communicate(timeout=TIMEOUT)
        finally:
            left = self._kill_group()
        assert not left, "a child process was left running"
        assert list(self.tmp.iterdir()) == []
        return self.popen.returncode, out, err

    def _kill_group(self) -> bool:
        """Whether anything of the demo's group was still there."""
        try:
            os.killpg(self.popen.pid, signal.SIGKILL)
        except ProcessLookupError:
            return False
        return True


def test_the_demo_prints_the_transcript(tmp_path):
    assert Run(tmp_path).finish() == (0, TRANSCRIPT.read_text(), "")


def test_the_transcript_is_short_and_narrow():
    lines = TRANSCRIPT.read_text().splitlines()
    assert len(lines) <= 45 and max(map(len, lines)) < 90


@pytest.mark.parametrize(
    ("change", "differs"),
    [
        (
            'run.STATE["tags"]["sg-demo-app"] = {"note": "owned by the web team"}',
            "part 2 tag text",
        ),
        ("run.SKIP = ()", "part 3 replies"),
        ('run.STATE["security_groups"]["sg-demo-api"]["rules"] = []', "part 3 replies"),
    ],
    ids=["harmless-tag", "step-not-skipped", "no-old-rule"],
)
def test_a_different_outcome_exits_1(tmp_path, change, differs):
    if "sg-demo-api" in change:
        # The skipped step would now have nothing to remove, so perform it.
        change += "\nrun.SKIP = ()"
    code, out, err = Run(tmp_path, change).finish()
    assert code == 1
    assert err.startswith(f"demo failed: {differs}: expected ") and err.count("\n") == 1, err
    assert out != TRANSCRIPT.read_text()


def test_a_verdict_that_differs_exits_1(tmp_path):
    """The calls go as expected; only the target read back does not."""
    change = 'run.HTTPS = {"port": 8443, "cidr": "192.0.2.0/24"}'
    code, out, err = Run(tmp_path, change).finish()
    assert code == 1
    assert err.startswith("demo failed: sg-demo-api: expected "), err
    assert "verdict:          failed" in out


def test_a_child_that_does_not_start_exits_1(tmp_path):
    # The fake target refuses a state file without its two keys.
    code, out, err = Run(tmp_path, 'run.STATE = {"tags": {}}').finish()
    assert code == 1
    assert err.startswith("demo failed: attested_changes.faketarget_http did not start: "), err
    assert "== 1." not in out


@pytest.mark.parametrize("send", [signal.SIGINT, signal.SIGTERM])
@pytest.mark.parametrize("whole_group", [False, True], ids=["demo", "group"])
def test_a_signal_stops_the_demo_and_its_children(tmp_path, send, whole_group):
    run = Run(tmp_path)
    for line in run.popen.stdout:
        if line.startswith("== 3."):  # all three servers are running
            break
    if whole_group:  # as Ctrl-C in a terminal does
        os.killpg(run.popen.pid, send)
    else:
        run.popen.send_signal(send)
    code, _, err = run.finish()
    assert (code, err) == (130, "demo interrupted\n")


def test_the_readme_holds_the_transcript():
    blocks = re.findall(r"^```text\n(.*?)^```$", (ROOT / "README.md").read_text(), re.M | re.S)
    assert TRANSCRIPT.read_text() in blocks


def test_the_recording_holds_the_transcript_and_nothing_local():
    header, *events = map(json.loads, (DEMO / "demo.cast").read_text().splitlines())
    assert header.keys() == {"version", "width", "height", "timestamp", "command"}
    assert header["command"] == "python examples/demo/run.py"
    shown = "".join(data for _, kind, data in events if kind == "o")
    assert shown.replace("\r\n", "\n") == TRANSCRIPT.read_text()
    assert [data for _, kind, data in events if kind != "o"] == ["0"]  # the exit code

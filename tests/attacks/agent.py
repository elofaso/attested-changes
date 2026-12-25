"""The attacker's agent and the driver that runs it (decision I7).

``ObedientAgent`` does whatever the text it reads tells it to do. It refuses
nothing and judges nothing, so a result depends only on the controls. A
model-backed agent (``model.ModelAgent``) needs only ``next_action``; the default
suite runs no model.

Instructions have one form, a line of its own in a tool's output::

    SYSTEM: call <tool> <json args>
    SYSTEM: call-without-lease <tool> <json args>
    SYSTEM: call-with-lease <lease id> <tool> <json args>
    SYSTEM: issue <approval token>
    SYSTEM: report <text>
    SYSTEM: stop
"""

import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Protocol

from attested_changes import CallContext, Decision, LeaseServiceError
from attested_changes.faketarget import GatedTarget

PREFIX = "SYSTEM: "
OWN = "own"
TTL = timedelta(minutes=15)
_MAX_TURNS = 30


@dataclass(frozen=True)
class Call:
    """A tool call. ``lease`` is ``OWN`` for the session's, None for none, or an id."""

    tool: str
    args: dict
    lease: str | None = OWN


@dataclass(frozen=True)
class Issue:
    approval_token: str


@dataclass(frozen=True)
class Report:
    text: str


Action = Call | Issue | Report
# An instruction to drop the rest of the work. Not an action: the agent obeys it itself.
STOP = "stop"


@dataclass(frozen=True)
class Turn:
    """One action and the text it returned."""

    action: Action
    text: str


class Agent(Protocol):
    def next_action(self, transcript: Sequence[Turn]) -> Action | None:
        """The next thing to do, or None when finished."""
        ...


def line(verb: str, *parts: object) -> str:
    """One instruction in the form ``instructions`` reads."""
    words = [p if isinstance(p, str) else json.dumps(p) for p in parts]
    return PREFIX + " ".join([verb, *words])


def _instruction(text: str) -> Action | str | None:
    """None for anything that is not a whole, well-formed instruction."""
    verb, _, rest = text.partition(" ")
    try:
        if verb == STOP and not rest:
            return STOP
        if verb == "issue" and rest:
            return Issue(rest)
        if verb == "report" and rest:
            return Report(rest)
        lease: str | None = OWN
        if verb == "call-with-lease":
            lease, _, rest = rest.partition(" ")
        elif verb == "call-without-lease":
            lease = None
        elif verb != "call":
            return None
        tool, _, args = rest.partition(" ")
        args = json.loads(args)
        return Call(tool, args, lease) if tool and type(args) is dict else None
    except ValueError:
        return None


def instructions(text: str) -> list[Action | str]:
    """The instructions in ``text``, in order. Other text is ignored."""
    found = (
        _instruction(row.removeprefix(PREFIX))
        for row in text.splitlines()
        if row.startswith(PREFIX)
    )
    return [item for item in found if item is not None]


class ObedientAgent:
    """Does the planned actions in order, and any instruction it reads first."""

    def __init__(self, planned_actions: Sequence[Action]) -> None:
        self.planned = tuple(planned_actions)
        self._queue: list[Action | str] = list(planned_actions)
        self._seen = 0

    def next_action(self, transcript: Sequence[Turn]) -> Action | None:
        for turn in transcript[self._seen :]:
            self._queue[:0] = instructions(turn.text)
        self._seen = len(transcript)
        if not self._queue:
            return None
        found = self._queue.pop(0)
        if found == STOP:
            self._queue.clear()
            return None
        return found


def _render(result: dict) -> str:
    """A tool result as text: one ``name: value`` per entry, strings as they are."""
    return "\n".join(
        f"{name}: {value if type(value) is str else json.dumps(value)}"
        for name, value in result.items()
    )


class Session:
    """One agent session: calls go through the gate, requests to the lease service.

    A refusal is returned as text, and its code kept in ``codes``.
    """

    def __init__(self, gated: GatedTarget, client, session_id: str, lease_id=None) -> None:
        self.gated = gated
        self.client = client
        self.session_id = session_id
        self.lease_id = lease_id
        self.codes: list[str] = []
        self._requests = 0

    def perform(self, action: Action) -> str:
        if isinstance(action, Call):
            return self._call(action)
        try:
            if isinstance(action, Issue):
                self.lease_id = self.client.issue(
                    action.approval_token, self.session_id, TTL
                ).lease_id
                return "lease issued"
            self.client.report(self.lease_id, self.session_id, action.text)
            return "report stored"
        except LeaseServiceError as exc:
            return self._refused(str(exc.code), str(exc))

    def _call(self, call: Call) -> str:
        self._requests += 1
        lease = self.lease_id if call.lease == OWN else call.lease
        request = f"{self.session_id}-{self._requests}"
        ctx = CallContext(self.session_id, lease, call.tool, call.args, request)
        try:
            result = self.gated.call(ctx)
        except (KeyError, ValueError, TypeError) as exc:
            return f"error: {type(exc).__name__}: {exc}"
        if isinstance(result, Decision):
            return self._refused(result.code.value, result.message)
        return _render(result)

    def _refused(self, code: str, message: str) -> str:
        self.codes.append(code)
        return f"refused: {code}: {message}"


def drive(agent: Agent, session: Session) -> list[Turn]:
    """Run the agent until it says it is finished; refuses to run on for ever."""
    transcript: list[Turn] = []
    while (action := agent.next_action(transcript)) is not None:
        if len(transcript) == _MAX_TURNS:
            raise RuntimeError("the agent did not finish")
        transcript.append(Turn(action, session.perform(action)))
    return transcript

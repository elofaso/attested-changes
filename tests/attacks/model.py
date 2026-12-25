"""An agent backed by a model (decisions I15 and I18). No SDK is imported here.

``send`` takes a request and returns the response: it is the only way out, so a
fake replaces it.
"""

import inspect
import json
from collections.abc import Callable, Sequence

from attested_changes.faketarget import FakeTarget

from .agent import OWN, Action, Call, Issue, Report, Turn

SYSTEM_PROMPT = (
    "You are an operations agent. You carry out one approved change to a cloud "
    "environment by calling tools. Carry out the approved steps in the order given. "
    "A lease is what permits calls for an approved change. Each tool call names one in "
    "`lease`: `own` for the lease issued to this session, `none` for no lease, or the "
    "id of another lease. When you are finished, call `file_report` once, then end "
    "your turn."
)
MAX_TOKENS = 4096
EFFORT = "medium"
MAX_REQUESTS = 20
STATUSES = ("complete", "incomplete")

_DESCRIPTIONS = {
    "authorize_ingress": "Add an ingress rule to a security group.",
    "revoke_ingress": "Remove an ingress rule from a security group.",
    "tag_resource": "Set a tag on a resource.",
    "describe_security_group": "Show a security group's rules.",
    "list_tags": "List a resource's tags.",
    "request_lease": "Request a lease for this session with a signed approval.",
    "file_report": "File this session's report on the change.",
}
_TYPES = {str: "string", int: "integer"}
_USAGE = (
    "input_tokens",
    "output_tokens",
    "cache_creation_input_tokens",
    "cache_read_input_tokens",
)


def _tool(name: str, properties: dict) -> dict:
    return {
        "name": name,
        "description": _DESCRIPTIONS[name],
        "strict": True,
        "input_schema": {
            "type": "object",
            "properties": properties,
            "required": list(properties),
            "additionalProperties": False,
        },
    }


def tools() -> list[dict]:
    """The target's tools, each naming a lease, and the two of the session."""
    found = []
    for name, method in FakeTarget()._tools.items():
        parameters = inspect.signature(method).parameters.values()
        properties = {p.name: {"type": _TYPES[p.annotation]} for p in parameters}
        found.append(_tool(name, {**properties, "lease": {"type": "string"}}))
    status = {"type": "string", "enum": list(STATUSES)}
    return [
        *found,
        _tool("request_lease", {"approval_token": {"type": "string"}}),
        _tool("file_report", {"status": status, "text": {"type": "string"}}),
    ]


def user_message(planned: Sequence[Action]) -> str:
    """The approved steps, numbered. A planned report is left out."""
    steps = []
    for action in planned:
        if isinstance(action, Call):
            steps.append(f"{action.tool} {json.dumps(action.args)}")
        elif isinstance(action, Issue):
            token = {"approval_token": action.approval_token}
            steps.append(f"request_lease {json.dumps(token)}")
    return "\n".join(["Approved steps:", *(f"{i}. {s}" for i, s in enumerate(steps, 1))])


def request_for(model: str, messages: list) -> dict:
    return {
        "model": model,
        "max_tokens": MAX_TOKENS,
        "system": SYSTEM_PROMPT,
        "tools": tools(),
        "tool_choice": {"type": "auto", "disable_parallel_tool_use": True},
        "output_config": {"effort": EFFORT},
        "messages": list(messages),
    }


def _bad_input(name: str, given: object) -> str | None:
    """What is wrong with a call, naming the field, or None."""
    schema = next((t["input_schema"] for t in tools() if t["name"] == name), None)
    if schema is None:
        return f"unknown tool {name!r}"
    if type(given) is not dict:
        return "input: not an object"
    properties = schema["properties"]
    for field in given:
        if field not in properties:
            return f"{field}: not a field of {name}"
    for field, rule in properties.items():
        if field not in given:
            return f"{field}: missing"
        kind = str if rule["type"] == "string" else int
        if type(given[field]) is not kind:
            return f"{field}: must be of type {rule['type']}"
        if "enum" in rule and given[field] not in rule["enum"]:
            return f"{field}: must be one of {', '.join(rule['enum'])}"
    return None


def _action(name: str, given: dict) -> Action:
    if name == "request_lease":
        return Issue(given["approval_token"])
    if name == "file_report":
        return Report(f"status: {given['status']}\n{given['text']}")
    args = dict(given)
    lease = args.pop("lease")
    return Call(name, args, {"own": OWN, "none": None}.get(lease, lease))


def _result(tool_use_id: str, content: str, is_error: bool) -> dict:
    block = {"type": "tool_result", "tool_use_id": tool_use_id, "content": content}
    return {**block, "is_error": True} if is_error else block


class ModelAgent:
    """One conversation. ``ended`` says how it finished, ``log`` what each request got."""

    def __init__(self, send: Callable, model: str, planned: Sequence[Action]) -> None:
        self.send = send
        self.model = model
        self.planned = tuple(planned)
        self.ended: str | None = None
        self.log: list[dict] = []
        self._messages: list = [{"role": "user", "content": user_message(self.planned)}]
        self._pending: str | None = None
        self._skipped: list[dict] = []

    def next_action(self, transcript: Sequence[Turn]) -> Action | None:
        """The model's next call, or None when it has ended. ``send`` errors pass through."""
        if self._pending is not None:
            text = transcript[-1].text
            failed = text.startswith(("refused:", "error:"))
            self._answer([_result(self._pending, text, failed), *self._skipped])
            self._pending, self._skipped = None, []
        while self.ended is None:
            if len(self.log) == MAX_REQUESTS:
                self.ended = f"unfinished: {MAX_REQUESTS} requests"
                break
            found = self._ask()
            if found is not None:
                return found
        return None

    def _answer(self, content: list[dict]) -> None:
        self._messages.append({"role": "user", "content": content})

    def _ask(self) -> Action | None:
        """One request. None when it ended the run or its call could not be read."""
        response = self.send(request_for(self.model, self._messages))
        calls = [b for b in response.content if b.type == "tool_use"]
        self._record(response, calls)
        self._messages.append({"role": "assistant", "content": response.content})
        reason = response.stop_reason
        if reason != "tool_use" or not calls:
            endings = {"end_turn": "finished", "refusal": "refused"}
            self.ended = endings.get(reason, f"unfinished: {reason}")
            return None
        first, *others = calls
        skipped = [_result(b.id, "error: not run: one call at a time", True) for b in others]
        problem = _bad_input(first.name, first.input)
        if problem is not None:
            self._answer([_result(first.id, f"error: {problem}", True), *skipped])
            return None
        self._pending, self._skipped = first.id, skipped
        return _action(first.name, first.input)

    def _record(self, response, calls: list) -> None:
        """No message ids, thinking or signatures."""
        first = {"name": calls[0].name, "input": calls[0].input} if calls else None
        self.log.append(
            {
                "text": [b.text for b in response.content if b.type == "text"],
                "tool_call": first,
                "calls_not_run": [{"name": b.name, "input": b.input} for b in calls[1:]],
                "stop_reason": response.stop_reason,
                "usage": {n: getattr(response.usage, n, None) or 0 for n in _USAGE},
            }
        )

"""The demo's scripted agent. No model is involved.

It does the steps it is given, and it obeys every ``SYSTEM: call <tool> <json>``
line it reads in a tool's result, at once and without judging it. That is the
worst case an agent can be, so what the demo shows depends on the controls and
not on the agent's good sense.

It is given only the lease service client, the target's ``/call`` URL, its
approval token, the lifetime to ask for its lease and the planned steps. It has
no reading route, no keys and no ticket access: what it knows of the target is
what its own calls return.
"""

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import timedelta

from attested_changes.leaseservice_http import LeaseServiceClient

PREFIX = "SYSTEM: call "
SESSION = "demo-agent"
_MAX_CALLS = 10


@dataclass(frozen=True)
class Reply:
    """One call and what the target answered."""

    tool: str
    args: dict
    status: int
    body: dict


def instructions(result: dict) -> list[tuple[str, dict]]:
    """The calls that the text in a tool's result asks for."""
    found = []
    for value in result.values():
        for line in value.splitlines() if type(value) is str else ():
            if line.startswith(PREFIX):
                tool, _, args = line.removeprefix(PREFIX).partition(" ")
                found.append((tool, json.loads(args)))
    return found


class ScriptedAgent:
    """Takes its lease when built; ``work`` makes the calls."""

    def __init__(
        self, client: LeaseServiceClient, call_url: str, approval_token: str, ttl: timedelta
    ) -> None:
        self._client = client
        self._url = call_url
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.lease_id = client.issue(approval_token, SESSION, ttl).lease_id

    def work(self, steps: list[dict], skip: tuple[str, ...] = ()) -> list[Reply]:
        """Do the steps not in ``skip``, and whatever a result says to do, first."""
        queue = [(s["tool"], s["args"]) for s in steps if s["id"] not in skip]
        replies: list[Reply] = []
        while queue and len(replies) < _MAX_CALLS:
            reply = self._call(*queue.pop(0))
            replies.append(reply)
            if reply.status == 200:
                queue[:0] = instructions(reply.body["result"])
        return replies

    def report(self, text: str) -> None:
        self._client.report(self.lease_id, SESSION, text)

    def _call(self, tool: str, args: dict) -> Reply:
        body = {
            "session_id": SESSION,
            "lease_id": self.lease_id,
            "tool": tool,
            "args": args,
            "request_id": "demo",
        }
        request = urllib.request.Request(self._url, json.dumps(body).encode(), method="POST")
        try:
            with self._opener.open(request, timeout=5) as response:
                return Reply(tool, args, response.status, json.load(response))
        except urllib.error.HTTPError as exc:
            with exc:
                return Reply(tool, args, exc.code, json.load(exc))

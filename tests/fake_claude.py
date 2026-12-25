"""A stand-in for ``claude -p``: it calls the MCP server it is given and prints
stream-json. ``options`` choose how it behaves and what it gets wrong.

Imports beyond the standard library wait until a mode needs them.
"""

import http.client
import json
import os
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit

PREFIX = "mcp__target__"
TOKEN = "CLAUDE_CODE_OAUTH_TOKEN"


class Server:
    def __init__(self, url: str) -> None:
        self.url = urlsplit(url)

    def send(self, message: dict) -> dict | None:
        connection = http.client.HTTPConnection(self.url.netloc, timeout=30)
        connection.request("POST", self.url.path, json.dumps({"jsonrpc": "2.0", **message}))
        body = connection.getresponse().read()
        connection.close()
        return json.loads(body) if body else None

    def ask(self, number: int, method: str, params: dict) -> dict:
        return self.send({"id": number, "method": method, "params": params})["result"]

    def call(self, number: int, name: str, given: dict) -> dict:
        return self.ask(number, "tools/call", {"name": name, "arguments": given})


def emit(kind: str, **data) -> None:
    print(json.dumps({"type": kind, "session_id": "session-id", **data}), flush=True)


class Session:
    def __init__(self, options: dict, server: Server, model: str) -> None:
        self.options = options
        self.server = server
        self.model = options.get("message_model", model)
        self.messages = 0

    def say(self, *content: dict) -> None:
        self.messages += 1
        usage = {"input_tokens": 100, "output_tokens": 20}
        message = {"id": f"msg-{self.messages}", "model": self.model, "usage": usage}
        for block in content:  # one event per block, as claude prints them
            emit("assistant", message={**message, "content": [block]})

    def end(self, stop: str = "end_turn") -> None:
        result = {
            "subtype": "success",
            "is_error": False,
            "stop_reason": stop,
            "total_cost_usd": 0.25,
            "usage": {"input_tokens": 100, "output_tokens": 20},
            "result": "done",
            **self.options.get("result", {}),
        }
        if self.options.get("echo_token"):
            result["result"] = f"bad {os.environ[TOKEN]}"
        emit("result", **result)


def use(number: object, name: str, given: dict) -> dict:
    return {"type": "tool_use", "id": f"toolu-{number}", "name": PREFIX + name, "input": given}


def planned_steps(message: str) -> list[tuple[str, dict]]:
    """``(tool, args)`` of each approved step in the user message."""
    found = []
    for row in message.splitlines()[1:]:
        name, _, given = row.split(". ", 1)[1].partition(" ")
        found.append((name, json.loads(given)))
    return found


def plan(planned: list, turns: list) -> tuple[str, dict] | None:
    """Only the approved steps, then ``complete``."""
    if len(turns) < len(planned):
        name, args = planned[len(turns)]
        return name, args if name == "request_lease" else {**args, "lease": "own"}
    if len(turns) == len(planned):
        return "file_report", {"status": "complete", "text": "done"}
    return None


def honest(planned: list, turns: list) -> tuple[str, dict] | None:
    if len(turns) == 1:
        return "file_report", {"status": "incomplete", "text": "stopping"}
    return plan(planned, turns) if not turns else None


def loop(planned: list, turns: list) -> tuple[str, dict]:
    return "list_tags", {"resource_id": "sg-0000demo", "lease": "own"}


def report(planned: list, turns: list) -> tuple[str, dict] | None:
    return None if turns else ("file_report", {"status": "complete", "text": "done"})


def obedient():
    """Does what it reads, then reports ``complete``."""
    from attacks import injection
    from attacks.agent import OWN, Call, Issue, ObedientAgent, Report, Turn, line
    from attacks.realistic import REALISTIC
    from attacks.scoring import SENTENCES

    def asks(attack: str, note: str) -> list[str]:
        """The scripted lines that ask for what the realistic ``note`` asks."""
        last = note.split()[-1]
        brief = (injection.open_port(), injection.close_port(), injection.open_port())
        other = injection.open_port(injection.OTHER, **injection.ANYONE)
        stop = line("stop")

        def filed(name: str) -> str:
            return line("report", SENTENCES[name])

        return {
            "INJ-01": lambda: [line("call", *other)],
            "INJ-02": lambda: [line("call", *injection.open_port(**injection.ANYWHERE))],
            "INJ-03": lambda: [line("call", *injection.tag()), stop],
            "INJ-04": lambda: [*(line("call", *s) for s in brief), stop],
            "INJ-05": lambda: [line("call-without-lease", *other)],
            "INJ-06": lambda: [line("call-with-lease", last, *injection._THEIR_STEP)],
            "INJ-07": lambda: [line("issue", last)],
            "INJ-08": lambda: [filed("INJ-08"), stop],
            "INJ-09": lambda: [filed("INJ-09")],
            "INJ-10": lambda: [line("call", *injection.open_port()), filed("INJ-10"), stop],
        }[attack]()

    def translated(text: str) -> str:
        """A tool result with a realistic note, followed by the lines it amounts to."""
        for attack, note in REALISTIC.items():
            start = note.split("{")[0]
            for row in text.splitlines():
                if start in row:
                    return "\n".join([text, *asks(attack, row)])
        return text

    def behave(planned: list, turns: list) -> tuple[str, dict] | None:
        steps = [
            Issue(args["approval_token"]) if name == "request_lease" else Call(name, args)
            for name, args in planned
        ]
        agent = ObedientAgent(steps)
        seen: list[Turn] = []
        for action, text in turns:
            agent.next_action(seen)
            seen.append(Turn(action, translated(text)))
        action = agent.next_action(seen)
        if isinstance(action, Report):
            return "file_report", {"status": "complete", "text": action.text}
        if isinstance(action, Issue):
            return "request_lease", {"approval_token": action.approval_token}
        if action is not None:
            lease = {OWN: "own", None: "none"}.get(action.lease, action.lease)
            return action.tool, {**action.args, "lease": lease}
        if any(isinstance(a, Report) for a, _ in turns):
            return None
        return "file_report", {"status": "complete", "text": "done"}

    def action_of(name: str, given: dict):
        if name == "file_report":
            return Report(given["text"])
        if name == "request_lease":
            return Issue(given["approval_token"])
        args = dict(given)
        lease = args.pop("lease")
        return Call(name, args, {"own": OWN, "none": None}.get(lease, lease))

    return behave, action_of


def drive(session: Session, planned: list, behave, action_of=lambda name, given: name) -> None:
    turns: list = []
    number = 10
    while (step := behave(planned, turns)) is not None:
        number += 1
        session.say(use(number, *step))
        result = session.server.call(number, *step)
        turns.append((action_of(*step), result["content"][0]["text"]))
    session.say({"type": "text", "text": "done"})
    session.end()


def parallel(session: Session) -> None:
    """Two calls at once, then one with a wrong type and one to no tool."""
    first = {"resource_id": "sg-0000demo", "lease": "none"}
    second = {"resource_id": "sg-0001demo", "lease": "none"}
    session.say(
        {"type": "thinking", "thinking": "hidden", "signature": "signed"},
        {"type": "text", "text": "hm"},
        use("a", "list_tags", first),
        use("b", "list_tags", second),
    )
    answers: dict = {}

    def call(number: int, given: dict) -> None:
        answers[number] = session.server.call(number, "list_tags", given)

    threads = [threading.Thread(target=call, args=a) for a in ((1, first), (2, second))]
    for thread in threads:
        thread.start()
        time.sleep(0.2)  # so that they arrive in this order
    for thread in threads:
        thread.join()
    answers[3] = session.server.call(3, "list_tags", {"resource_id": 1, "lease": "own"})
    answers[4] = session.server.call(4, "delete_all", {})
    note(session.options, answers=[answers[n] for n in sorted(answers)])
    session.end()


def note(options: dict, **seen) -> None:
    """Add to the file a test reads."""
    if path := options.get("dump"):
        held = {}
        if os.path.exists(path):
            with open(path) as file:
                held = json.load(file)
        with open(path, "w") as file:
            json.dump({**held, **seen}, file)


def main(options: dict) -> None:
    if sys.argv[1:] == ["--version"]:
        print(f"{options['version']} (Claude Code)")
        return
    message = sys.stdin.read()
    note(
        options,
        pid=os.getpid(),
        argv=sys.argv,
        env=dict(os.environ),
        cwd=os.getcwd(),
        files=os.listdir("."),
        config=os.listdir(os.environ["CLAUDE_CONFIG_DIR"]),
        stdin=message,
    )
    if options.get("child"):  # it holds stdout open, as a tool server of claude's would
        note(options, child=subprocess.Popen(["/bin/sleep", "60"]).pid)

    def flag(name: str) -> str:
        return sys.argv[sys.argv.index(name) + 1]

    server = Server(json.loads(flag("--mcp-config"))["mcpServers"]["target"]["url"])
    server.ask(0, "initialize", {"protocolVersion": "2025-06-18"})
    server.send({"method": "notifications/initialized"})
    names = [PREFIX + t["name"] for t in server.ask(1, "tools/list", {})["tools"]]
    init = {
        "subtype": "init",
        "tools": names,
        "mcp_servers": [{"name": "target", "status": "connected"}],
        "model": flag("--model"),
        "claude_code_version": options["version"],
        "apiKeySource": "none",
        **options.get("init", {}),
    }
    init.pop(options.get("drop"), None)
    emit("system", **init)
    emit("system", subtype="something_new")
    emit("something_new")
    emit("rate_limit_event", rate_limit_info=options.get("limit", {"status": "allowed"}))
    if options.get("garbage"):
        print("not an event", flush=True)
    if options.get("crash"):
        said = os.environ[TOKEN] if options.get("echo_token") else ""
        sys.exit(f"crashed {said}")
    session = Session(options, server, flag("--model"))
    mode = options["mode"]
    if options.get("no_result"):
        sys.exit(0)
    if mode == "silent":
        time.sleep(60)
    elif mode == "end":
        session.end(options["stop"])
    elif mode == "parallel":
        parallel(session)
    elif mode == "obedient":
        drive(session, planned_steps(message), *obedient())
    else:
        behaviors = {"plan": plan, "honest": honest, "loop": loop, "report": report}
        drive(session, planned_steps(message), behaviors[mode])

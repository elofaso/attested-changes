import json
import logging
import os
from datetime import datetime, timedelta

import pytest

from attested_changes import (
    AdmitEvent,
    CallContext,
    CompleteEvent,
    Entry,
    EvidenceError,
    EvidenceLog,
    EvidenceStore,
    FileTickets,
    IssueCode,
    LeaseIssueError,
    LeaseService,
    LeaseServiceError,
    MintError,
    Plan,
    PlanRegistry,
    RefusalCode,
    RemoteAdmitter,
    Signer,
    Verifier,
    approve,
    plan_hash,
    verify_approval,
)
from attested_changes.credentials import session_policy
from conftest import T0, make_service, plan_dict, scoped_plan_dict, write_ticket

TTL = timedelta(minutes=30)
HOST = {"host": "a.example.com"}
STEPS = ("host.stop", "host.snapshot", "host.delete")


@pytest.fixture
def scoped() -> Plan:
    return Plan.from_dict(scoped_plan_dict())


@pytest.fixture
def parts(clock, scoped):
    return make_service(clock, scoped)


def token_for(plan, signer, at=T0):
    return approve(plan, "approver@example.com", signer, at)


def refused(service, token, code, session="session-1", ttl=TTL):
    with pytest.raises(LeaseIssueError) as raised:
        service.issue(token, session, ttl)
    assert raised.value.code is code
    return str(raised.value)


def test_issue(parts, scoped, clock):
    service, approver, sts = parts
    issued = service.issue(token_for(scoped, approver), "session-1", TTL)
    lease = issued.lease
    assert (lease.plan_hash, lease.ticket, lease.session_id) == (
        plan_hash(scoped),
        "CHG-0001",
        "session-1",
    )
    assert (lease.issued_at, lease.expires_at) == (T0, T0 + TTL)
    assert lease.scope == ("tagger", "reader")
    assert len(lease.lease_id) == 32
    payload = Verifier.from_signer(service._signer).verify(issued.token, "lease")
    assert payload == lease.to_dict()
    name = f"CHG-0001-{lease.lease_id[:16]}"
    assert sts.calls == [
        (scope.role_arn, name, session_policy(scope), 1800) for scope in scoped.credentials
    ]
    assert list(issued.credentials) == ["tagger", "reader"]
    assert all(c.expiration == lease.expires_at for c in issued.credentials.values())
    text = repr(issued) + str(issued)
    assert "fake-secret" not in text and "fake-token" not in text


@pytest.mark.parametrize(
    "ttl, duration",
    [
        (timedelta(seconds=1), 900),
        (timedelta(seconds=900, microseconds=1), 901),
        (timedelta(hours=1), 3600),
        (timedelta(hours=2), 3600),
    ],
)
def test_mint_duration(clock, scoped, ttl, duration):
    service, approver, sts = make_service(clock, scoped, max_ttl=timedelta(hours=3))
    service.issue(token_for(scoped, approver), "session-1", ttl)
    assert [call[3] for call in sts.calls] == [duration, duration]


def test_no_scopes_needs_no_minter(clock, plan):
    service, approver, _ = make_service(clock, plan, minter=None)
    assert service.issue(token_for(plan, approver), "session-1", TTL).credentials == {}


def test_bad_approval(parts, scoped):
    service, approver, _ = parts
    payload = verify_approval(token_for(scoped, approver), Verifier.from_signer(approver))
    wrong_ticket = approver.sign(
        "approval",
        {
            "plan_hash": payload.plan_hash,
            "ticket": "CHG-0002",
            "approver": "a",
            "approved_at": T0.isoformat(),
            "scope": list(payload.scope),
        },
    )
    for token in (
        "junk",
        None,
        token_for(scoped, Signer.generate()),
        approver.sign("lease", {}),
        approver.sign("approval", {}),
        wrong_ticket,
        token_for(scoped, approver, T0 + timedelta(minutes=2)),
    ):
        refused(service, token, IssueCode.BAD_APPROVAL)


def test_clock_skew_is_tolerated(parts, scoped):
    service, approver, _ = parts
    service.issue(token_for(scoped, approver, T0 + timedelta(seconds=60)), "session-1", TTL)


def test_approval_expiry(parts, scoped, clock):
    service, approver, _ = parts
    old = token_for(scoped, approver, T0 - timedelta(hours=24, seconds=1))
    refused(service, old, IssueCode.APPROVAL_EXPIRED)
    service.issue(token_for(scoped, approver, T0 - timedelta(hours=24)), "session-1", TTL)


def test_unknown_plan(parts, plan):
    service, approver, _ = parts
    refused(service, token_for(plan, approver), IssueCode.UNKNOWN_PLAN)


def test_plan_altered_in_the_registry(parts, scoped):
    service, approver, sts = parts
    token = token_for(scoped, approver)
    service._registry.get(plan_hash(scoped)).steps[0].args["host"] = "b.example.com"
    refused(service, token, IssueCode.UNKNOWN_PLAN)
    assert sts.calls == []


def test_ttl(parts, scoped):
    service, approver, _ = parts
    token = token_for(scoped, approver)
    refused(service, token, IssueCode.TTL_TOO_LONG, ttl=timedelta(hours=1, seconds=1))
    refused(service, token, IssueCode.BAD_REQUEST, ttl=timedelta(0))
    refused(service, token, IssueCode.BAD_REQUEST, ttl=-TTL)
    refused(service, token, IssueCode.BAD_REQUEST, session="")
    service.issue(token, "session-1", timedelta(hours=1))


def test_one_lease_per_approval(parts, scoped, clock):
    service, approver, sts = parts
    token = token_for(scoped, approver)
    service.issue(token, "session-1", TTL)
    refused(service, token, IssueCode.APPROVAL_REUSED)
    refused(service, token, IssueCode.APPROVAL_REUSED, session="session-2")
    assert len(sts.calls) == 2
    clock.advance(minutes=1)
    service.issue(token_for(scoped, approver, clock()), "session-1", TTL)


def test_scope_mismatch(parts, scoped):
    service, approver, _ = parts
    token = approver.sign(
        "approval",
        {
            "plan_hash": plan_hash(scoped),
            "ticket": scoped.ticket,
            "approver": "a",
            "approved_at": T0.isoformat(),
            "scope": ["tagger"],
        },
    )
    refused(service, token, IssueCode.SCOPE_MISMATCH)


def test_no_minter(clock, scoped):
    service, approver, _ = make_service(clock, scoped, minter=None)
    token = token_for(scoped, approver)
    refused(service, token, IssueCode.NO_MINTER)
    refused(service, token, IssueCode.NO_MINTER)  # the approval was not used up
    assert service._entries == {}


class FailingSts:
    def __init__(self, error):
        self.error, self.calls = error, 0

    def assume(self, *args):
        self.calls += 1
        raise self.error


@pytest.mark.parametrize(
    "error, shown",
    [(MintError("denied"), "denied"), (RuntimeError("s3cr3t-value"), "RuntimeError")],
)
def test_mint_failure_stores_nothing(clock, scoped, error, shown):
    service, approver, _ = make_service(clock, scoped, minter=FailingSts(error))
    token = token_for(scoped, approver)
    message = refused(service, token, IssueCode.MINT_FAILED)
    assert shown in message and "s3cr3t" not in message
    assert service._entries == {}
    refused(service, token, IssueCode.MINT_FAILED)  # not APPROVAL_REUSED


def issue(parts, scoped, session="session-1"):
    service, approver, _ = parts
    return service.issue(token_for(scoped, approver), session, TTL).lease.lease_id


def call(lease_id, tool, request_id="req", session="session-1"):
    return CallContext(session, lease_id, tool, HOST, request_id)


def test_two_plugin_instances_share_one_cursor(parts, scoped):
    service = parts[0]
    lease_id = issue(parts, scoped)
    first, second = RemoteAdmitter(service), RemoteAdmitter(service)
    assert first.admit(call(lease_id, STEPS[0])).allowed
    assert second.admit(call(lease_id, STEPS[0])).code is RefusalCode.STEP_MISMATCH
    assert second.admit(call(lease_id, STEPS[1])).allowed
    assert first.admit(call(lease_id, STEPS[2])).allowed
    assert second.admit(call(lease_id, STEPS[0])).code is RefusalCode.PLAN_COMPLETE


def test_unknown_lease_and_wrong_session(parts, scoped):
    service = parts[0]
    lease_id = issue(parts, scoped)
    decision = service.admit("nope", "session-1", STEPS[0], HOST)
    assert (decision.code, decision.message) == (RefusalCode.NO_LEASE, "unknown lease")
    wrong = service.admit(lease_id, "session-2", STEPS[0], HOST)
    assert wrong.code is RefusalCode.LEASE_SESSION_MISMATCH


def test_revoke(parts, scoped):
    service = parts[0]
    lease_id = issue(parts, scoped)
    assert service.admit(lease_id, "session-1", STEPS[0], HOST).allowed
    service.revoke(lease_id)
    assert service.admit(lease_id, "session-1", STEPS[1], HOST).code is RefusalCode.GATE_SEALED
    with pytest.raises(LeaseServiceError, match="unknown lease"):
        service.revoke("nope")


def test_expired_lease(parts, scoped, clock):
    service = parts[0]
    lease_id = issue(parts, scoped)
    clock.advance(minutes=30)
    decision = service.admit(lease_id, "session-1", STEPS[0], HOST)
    assert decision.code is RefusalCode.LEASE_EXPIRED


def test_broken_clock_refuses(parts, scoped, clock):
    service = parts[0]
    lease_id = issue(parts, scoped)

    def broken():
        raise RuntimeError("no clock")

    service._entries[lease_id].gate._clock = broken
    decision = service.admit(lease_id, "session-1", STEPS[0], HOST)
    assert not decision.allowed and "no clock" in decision.message


def test_events_in_order(parts, scoped):
    service = parts[0]
    lease_id = issue(parts, scoped)
    first = service.admit(lease_id, "session-1", STEPS[0], HOST, "r1")
    service.admit(lease_id, "session-1", "host.delete", HOST, "r2")
    service.complete(lease_id, first, "returned")
    events = service.events
    assert isinstance(events, tuple)
    assert [type(e) for e in events] == [AdmitEvent, AdmitEvent, CompleteEvent]
    assert [e.request_id for e in events] == ["r1", "r2", "r1"]
    assert events[2].tool == STEPS[0] and events[2].outcome == "returned"


def test_complete_only_what_was_admitted_once(parts, scoped):
    service = parts[0]
    lease_id = issue(parts, scoped)
    refusal = service.admit(lease_id, "session-1", "host.delete", HOST)
    allowed = service.admit(lease_id, "session-1", STEPS[0], HOST)
    for target, decision, outcome in (
        (lease_id, refusal, "returned"),
        ("nope", allowed, "returned"),
        (lease_id, allowed, "verified"),
    ):
        with pytest.raises(LeaseServiceError):
            service.complete(target, decision, outcome)
    service.complete(lease_id, allowed, "error")
    with pytest.raises(LeaseServiceError, match="awaiting completion"):
        service.complete(lease_id, allowed, "returned")


def test_remote_admitter_completion_and_local_events(parts, scoped):
    service = parts[0]
    lease_id = issue(parts, scoped)
    admitter = RemoteAdmitter(service)
    ctx = call(lease_id, STEPS[0])
    decision = admitter.admit(ctx)
    admitter.complete(ctx, decision, {"isError": True})
    assert service.events[-1].outcome == admitter.events[-1].outcome == "error"
    admitter.complete(ctx, decision, {})  # refused by the service; does not raise
    admitter.refuse(ctx, RefusalCode.PLUGIN_MISCONFIGURED, "local")
    assert len(service.events) == 2
    assert admitter.events[-1].decision.message == "local"


def test_remote_admitter_with_no_lease_does_not_ask(parts):
    admitter = RemoteAdmitter(None)  # any use of the client would be SERVICE_UNAVAILABLE
    assert admitter.admit(call(None, STEPS[0])).code is RefusalCode.NO_LEASE


@pytest.mark.parametrize("reply", [RuntimeError("down"), TimeoutError(), None, {"allowed": True}])
def test_remote_admitter_fails_closed(reply):
    class Client:
        def admit(self, *args):
            if isinstance(reply, Exception):
                raise reply
            return reply

    admitter = RemoteAdmitter(Client())
    decision = admitter.admit(call("lease-1", STEPS[0]))
    assert not decision.allowed and decision.code is RefusalCode.SERVICE_UNAVAILABLE
    assert admitter.events[-1].decision == decision


def test_concurrent_use_of_one_approval(parts, scoped):
    from concurrent.futures import ThreadPoolExecutor

    service, approver, _ = parts
    token = token_for(scoped, approver)

    def attempt(_):
        try:
            service.issue(token, "session-1", TTL)
            return True
        except LeaseIssueError:
            return False

    with ThreadPoolExecutor(8) as pool:
        assert sum(pool.map(attempt, range(32))) == 1


def test_bare_plan_dict_still_issues(clock):
    plan = Plan.from_dict(plan_dict())
    service, approver, sts = make_service(clock, plan)
    assert service.issue(token_for(plan, approver), "s", TTL).lease.scope == ()
    assert sts.calls == []


def codes_in(service_log):
    return [json.loads(line)["data"].get("code") for line in service_log.read_bytes().splitlines()]


def guarded(clock, tmp_path, plan=None, **options):
    plan = plan or Plan.from_dict(plan_dict())
    service, approver, sts = make_service(
        clock, plan, evidence=EvidenceStore(tmp_path / "log"), **options
    )
    return service, token_for(plan, approver), plan


def assert_refused_and_logged(service, token, code, tmp_path):
    refused(service, token, code)
    log = tmp_path / "log" / "service.jsonl"
    assert codes_in(log) == [code.value]
    assert token.encode() not in log.read_bytes()
    assert service._entries == {} and service._used_approvals == set()


def test_no_checks(clock, tmp_path):
    plan = Plan.from_dict({**plan_dict(), "checks": []})
    service, token, _ = guarded(clock, tmp_path, plan)
    assert_refused_and_logged(service, token, IssueCode.NO_CHECKS, tmp_path)


def test_check_the_verifier_cannot_read(clock, tmp_path):
    service, token, _ = guarded(clock, tmp_path, check_tools=frozenset({"other"}))
    assert_refused_and_logged(service, token, IssueCode.UNCHECKABLE_PLAN, tmp_path)


def test_check_that_does_not_compile(clock, tmp_path):
    data = plan_dict()
    data["checks"][0]["select"] = "Hosts["
    service, token, _ = guarded(clock, tmp_path, Plan.from_dict(data))
    assert_refused_and_logged(service, token, IssueCode.UNCHECKABLE_PLAN, tmp_path)


def window(start, end):
    return {
        "window_start": (T0 + timedelta(minutes=start)).isoformat(),
        "window_end": (T0 + timedelta(minutes=end)).isoformat(),
    }


@pytest.mark.parametrize(
    "overrides, code",
    [
        (None, IssueCode.TICKET_UNAVAILABLE),
        ({"id": "CHG-0002"}, IssueCode.TICKET_UNAVAILABLE),
        ({"status": "draft"}, IssueCode.TICKET_NOT_APPROVED),
        ({"status": "Approved"}, IssueCode.TICKET_NOT_APPROVED),
        (window(1, 60), IssueCode.TICKET_OUTSIDE_WINDOW),
        (window(-60, -1), IssueCode.TICKET_OUTSIDE_WINDOW),
        (window(0, 29), IssueCode.TICKET_OUTSIDE_WINDOW),
    ],
)
def test_ticket_refusals(clock, tmp_path, overrides, code):
    service, token, _ = guarded(clock, tmp_path, tickets=FileTickets(tmp_path / "t"))
    if overrides is not None:
        write_ticket(tmp_path / "t", **overrides)
    assert_refused_and_logged(service, token, code, tmp_path)


def test_lease_may_fill_the_window(clock, tmp_path):
    service, token, _ = guarded(clock, tmp_path, tickets=FileTickets(tmp_path / "t"))
    write_ticket(tmp_path / "t", **window(0, 30))
    service.issue(token, "session-1", TTL)


def broken_append(*args, **kwargs):
    raise EvidenceError("disk")


def test_issue_without_an_evidence_log(clock, tmp_path, monkeypatch):
    service, token, _ = guarded(clock, tmp_path)
    with monkeypatch.context() as patch:
        patch.setattr(EvidenceLog, "append", broken_append)
        refused(service, token, IssueCode.EVIDENCE_UNAVAILABLE)
    assert service._entries == {}
    service.issue(token, "session-1", TTL)  # the approval was not used up


def test_mint_failure_ends_the_log_and_lists_nothing(clock, scoped):
    service, approver, _ = make_service(clock, scoped, minter=FailingSts(MintError("denied")))
    refused(service, token_for(scoped, approver), IssueCode.MINT_FAILED)
    directory = service._evidence.directory
    (log,) = [p for p in directory.iterdir() if p.name != "service.jsonl"]
    entries = service._evidence.read(log.stem)
    assert [e.type for e in entries] == ["issued", "ended"]
    assert entries[-1].data == {"reason": "mint_failed"}
    assert service.ended_leases() == []
    assert codes_in(directory / "service.jsonl") == ["MINT_FAILED"]


@pytest.mark.parametrize("same", ["approval-service", "approval-verdict", "service-verdict"])
def test_equal_keys_are_refused(tmp_path, same):
    approver, signer, verdict = Signer.generate(), Signer.generate(), Signer.generate()
    if same == "approval-service":
        approver = signer
    elif same == "approval-verdict":
        verdict = approver
    else:
        verdict = signer
    with pytest.raises(ValueError, match="must all differ"):
        LeaseService(
            PlanRegistry(),
            Verifier.from_signer(approver),
            signer,
            None,
            evidence=EvidenceStore(tmp_path),
            tickets=FileTickets(tmp_path),
            verdict_verifier=Verifier.from_signer(verdict),
            check_tools=frozenset(),
        )


def types(service, lease_id):
    return [e.type for e in service.evidence(lease_id)]


def test_issued_entry(parts, scoped):
    service, approver, _ = parts
    token = token_for(scoped, approver)
    issued = service.issue(token, "session-1", TTL)
    (entry,) = service.evidence(issued.lease.lease_id)
    assert entry.data == {
        "plan": scoped.to_dict(),
        "approval_token": token,
        "lease_token": issued.token,
    }


def test_admit_is_on_disk_before_the_allow(parts, scoped, monkeypatch):
    service = parts[0]
    lease_id = issue(parts, scoped)
    real, order = EvidenceLog.append, []

    def spy(log, type_, data, at):
        entry = real(log, type_, data, at)
        on_disk = log.path.read_bytes().count(b'"type":"admit"')
        order.append((type_, on_disk, len(service._events), dict(service._entries[lease_id].pending)))
        return entry

    monkeypatch.setattr(EvidenceLog, "append", spy)
    decision = service.admit(lease_id, "session-1", STEPS[0], HOST, "r1")
    order.append("returned")
    assert decision.allowed
    assert order == [("admit", 1, 0, {}), "returned"]


def test_unlogged_call_is_refused_and_ends_the_lease(parts, scoped, monkeypatch):
    service = parts[0]
    lease_id = issue(parts, scoped)
    real = os.fsync
    calls = []

    def once(fd):
        calls.append(fd)
        if len(calls) == 1:
            raise OSError("disk")
        real(fd)

    monkeypatch.setattr(os, "fsync", once)
    decision = service.admit(lease_id, "session-1", STEPS[0], HOST)
    assert not decision.allowed and decision.code is RefusalCode.EVIDENCE_UNAVAILABLE
    assert service._entries[lease_id].pending == {}
    assert service.status(lease_id)["reason"] == "evidence_failure"
    assert service.admit(lease_id, "session-1", STEPS[1], HOST).code is RefusalCode.GATE_SEALED
    assert service.ended_leases() == [lease_id]


def test_lasting_disk_failure_refuses_everything(parts, scoped, monkeypatch):
    service = parts[0]
    lease_id = issue(parts, scoped)

    def broken(fd):
        raise OSError("disk")

    monkeypatch.setattr(os, "fsync", broken)
    assert not service.admit(lease_id, "session-1", STEPS[0], HOST).allowed
    assert not service.admit(lease_id, "session-1", STEPS[1], HOST).allowed


def test_unlogged_refusal_ends_the_lease(parts, scoped, monkeypatch):
    service = parts[0]
    lease_id = issue(parts, scoped)
    with monkeypatch.context() as patch:
        patch.setattr(EvidenceLog, "append", broken_append)
        decision = service.admit(lease_id, "session-1", "host.delete", HOST)
    assert decision.code is RefusalCode.STEP_MISMATCH
    assert not service.admit(lease_id, "session-1", STEPS[0], HOST).allowed
    assert service.status(lease_id)["reason"] == "evidence_failure"


def test_unlogged_completion_ends_the_lease_and_raises(parts, scoped, monkeypatch):
    service = parts[0]
    lease_id = issue(parts, scoped)
    decision = service.admit(lease_id, "session-1", STEPS[0], HOST)
    with monkeypatch.context() as patch:
        patch.setattr(EvidenceLog, "append", broken_append)
        with pytest.raises(LeaseServiceError) as raised:
            service.complete(lease_id, decision, "returned")
    assert raised.value.code == "EVIDENCE_UNAVAILABLE"
    assert service.status(lease_id)["reason"] == "evidence_failure"


def test_refused_args_are_not_logged(parts, scoped):
    service = parts[0]
    lease_id = issue(parts, scoped)
    for target in (lease_id, "nope"):
        service.admit(target, "session-1", "host.delete", {"password": "s3cr3t-value"})
        service.admit(target, "session-1", "t\ud800" + "x" * 1000, {1: "s3cr3t-value"}, "\ud800")
    directory = service._evidence.directory
    written = b"".join(p.read_bytes() for p in directory.iterdir())
    assert b"s3cr3t" not in written and b"x" * 300 not in written
    assert types(service, lease_id) == ["issued", "admit", "admit"]
    assert service.status(lease_id)["state"] == "active"
    assert b"unknown_lease" in (directory / "service.jsonl").read_bytes()


def shorter_chain(path):
    path.unlink()
    EvidenceLog(path, "service").append("issue_refused", {"code": "X"}, T0)


def same_size_chain(path):
    """The entries with one code respelled: the chain holds and so does the size."""
    entries = [Entry.from_dict(json.loads(row)) for row in path.read_bytes().splitlines()]
    size = path.stat().st_size
    path.unlink()
    log = EvidenceLog(path, "service")
    for entry in entries:
        data = dict(entry.data)
        if "code" in data:
            data["code"] = data["code"].lower()
        log.append(entry.type, data, datetime.fromisoformat(entry.time))
    assert path.stat().st_size == size


@pytest.mark.parametrize(
    "change",
    [shorter_chain, same_size_chain, lambda path: path.unlink()],
    ids=["shorter", "same", "deleted"],
)
def test_a_changed_service_log_stops_issue_until_restored(
    clock, scoped, tmp_path, caplog, change
):
    service, approver, sts = make_service(clock, scoped, evidence=EvidenceStore(tmp_path))
    running = service.issue(token_for(scoped, approver), "session-1", TTL).lease.lease_id
    for _ in range(2):
        refused(service, "not-an-approval", IssueCode.BAD_APPROVAL)
    path = tmp_path / "service.jsonl"
    original = path.read_bytes()
    change(path)
    changed = path.read_bytes() if path.exists() else None
    token = token_for(scoped, approver, T0 + timedelta(seconds=1))
    clock.advance(seconds=1)
    mints = len(sts.calls)

    refused(service, token, IssueCode.EVIDENCE_UNAVAILABLE, session="secret-session")
    decision = service.admit("secret-lease", "secret-session", "host.delete", {"a": "secret"})
    assert decision.code is RefusalCode.NO_LEASE
    assert len(sts.calls) == mints
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert [r.name for r in errors] == ["attested_changes.leaseservice"] * 2
    assert "issue_refused" in errors[0].getMessage()
    assert "unknown_lease" in errors[1].getMessage()
    assert all(r.exc_info is None for r in errors)
    assert "secret" not in caplog.text and token not in caplog.text
    assert (path.read_bytes() if path.exists() else None) == changed  # nothing appended
    assert service.admit(running, "session-1", STEPS[0], HOST).allowed

    path.write_bytes(original)
    service.issue(token, "session-1", TTL)


def test_a_service_log_that_appeared_stops_issue(clock, scoped, tmp_path):
    service, approver, _ = make_service(clock, scoped, evidence=EvidenceStore(tmp_path))
    (tmp_path / "service.jsonl").write_bytes(b"")
    refused(service, token_for(scoped, approver), IssueCode.EVIDENCE_UNAVAILABLE)


@pytest.mark.parametrize("reason", ["completed", "step_error", "revoked", "expired"])
def test_a_lease_ends_once(parts, scoped, clock, reason):
    service = parts[0]
    lease_id = issue(parts, scoped)
    for tool in STEPS if reason == "completed" else STEPS[:1]:
        decision = service.admit(lease_id, "session-1", tool, HOST)
        service.complete(lease_id, decision, "error" if reason == "step_error" else "returned")
    if reason == "revoked":
        service.revoke(lease_id)
    if reason == "expired":
        clock.advance(minutes=30)
    assert service.status(lease_id)["reason"] == reason
    service.revoke(lease_id)
    clock.advance(hours=1)
    ended = [e.data for e in service.evidence(lease_id) if e.type == "ended"]
    assert ended == [{"reason": reason}]
    assert not service.admit(lease_id, "session-1", STEPS[1], HOST).allowed
    assert types(service, lease_id)[-1] == "admit"  # still logged after the end


def test_clock_going_back_does_not_reopen_an_expired_lease(parts, scoped, clock):
    service = parts[0]
    lease_id = issue(parts, scoped)
    clock.advance(minutes=30)
    assert service.ended_leases() == [lease_id]
    clock.advance(minutes=-10)
    assert service.admit(lease_id, "session-1", STEPS[0], HOST).code is RefusalCode.GATE_SEALED


def test_report(parts, scoped):
    service = parts[0]
    lease_id = issue(parts, scoped)
    for session, text in (("session-2", "x"), ("session-1", "é" * 2049), ("session-1", "\ud800")):
        with pytest.raises(LeaseServiceError):
            service.report(lease_id, session, text)
    service.report(lease_id, "session-1", "é" * 2048)
    with pytest.raises(LeaseServiceError) as raised:
        service.report(lease_id, "session-1", "again")
    assert raised.value.code == "REPORT_EXISTS"
    assert types(service, lease_id) == ["issued", "agent_report"]


@pytest.mark.parametrize("method", ["evidence", "status", "revoke"])
def test_unknown_lease_is_named(parts, method):
    with pytest.raises(LeaseServiceError) as raised:
        getattr(parts[0], method)("nope")
    assert raised.value.code == "UNKNOWN_LEASE"


def test_completion_names_its_step(parts, scoped):
    service = parts[0]
    lease_id = issue(parts, scoped)
    decision = service.admit(lease_id, "session-1", STEPS[0], HOST)
    service.complete(lease_id, decision, "returned")
    event = service.events[-1]
    assert (event.lease_id, event.step_index, event.step_id) == (lease_id, 0, "stop")


def restarted(service, clock):
    """A new service with the same keys, on the evidence the first one left."""
    return LeaseService(
        service._registry,
        service._verifier,
        service._signer,
        service._minter,
        clock,
        evidence=EvidenceStore(service._evidence.directory),
        tickets=service._tickets,
        verdict_verifier=service._verdicts,
        check_tools=service._check_tools,
    )


def test_a_used_approval_stays_used_after_a_restart(parts, scoped, clock):
    service, approver, _ = parts
    token = token_for(scoped, approver)
    service.issue(token, "session-1", TTL)
    again = restarted(service, clock)
    refused(again, token, IssueCode.APPROVAL_REUSED)
    clock.advance(seconds=1)
    again.issue(token_for(scoped, approver, clock()), "session-1", TTL)


def test_a_failed_mint_leaves_the_approval_unused_after_a_restart(clock, scoped):
    service, approver, _ = make_service(clock, scoped, minter=FailingSts(MintError("denied")))
    token = token_for(scoped, approver)
    refused(service, token, IssueCode.MINT_FAILED)
    refused(restarted(service, clock), token, IssueCode.MINT_FAILED)  # not APPROVAL_REUSED


def test_a_log_damaged_after_the_first_entry_still_counts(parts, scoped, clock):
    service, approver, _ = parts
    token = token_for(scoped, approver)
    lease_id = service.issue(token, "session-1", TTL).lease.lease_id
    with service._evidence.path(lease_id).open("ab") as file:
        file.write(b'{"seq": 1, "ty')
    refused(restarted(service, clock), token, IssueCode.APPROVAL_REUSED)


def test_a_damaged_first_entry_stops_the_start(parts, scoped, clock):
    service = parts[0]
    path = service._evidence.path(issue(parts, scoped))
    path.write_bytes(path.read_bytes().replace(b"approval_token", b"approval_tokem"))
    with pytest.raises(EvidenceError, match=path.name):
        restarted(service, clock)


@pytest.mark.parametrize("left", [b"", b'{"data":{"approval_to'])
def test_an_unfinished_first_entry_was_never_issued(parts, scoped, clock, left):
    service, approver, _ = parts
    service._evidence.path("0" * 32).write_bytes(left)
    restarted(service, clock).issue(token_for(scoped, approver), "session-1", TTL)

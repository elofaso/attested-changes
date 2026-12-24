from datetime import timedelta

import pytest

from attested_changes import (
    AdmitEvent,
    CallContext,
    CompleteEvent,
    IssueCode,
    LeaseIssueError,
    LeaseServiceError,
    MintError,
    Plan,
    RefusalCode,
    RemoteAdmitter,
    Signer,
    Verifier,
    approve,
    plan_hash,
    verify_approval,
)
from attested_changes.credentials import session_policy
from conftest import T0, make_service, plan_dict, scoped_plan_dict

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

import base64
import json
import logging
import threading
from dataclasses import replace
from datetime import datetime, timedelta

import pytest

from attested_changes import (
    EvidenceStore,
    FakeReader,
    LeaseServiceError,
    Plan,
    ReadError,
    Signer,
    VerificationError,
    Verifier,
    approve,
    canonical_json,
    plan_hash,
    verify_anchor,
    verify_chain,
)
from conftest import GROUP, STEPS, T0, World, scope_dict, target_plan_dict


class Wrapped:
    """The service, with chosen methods replaced."""

    def __init__(self, service, **methods):
        self._service = service
        self.__dict__.update(methods)

    def __getattr__(self, name):
        return getattr(self._service, name)


class Failing(FakeReader):
    """Raises for ``tool``, for the first ``times`` reads."""

    def __init__(self, target, tool="list_tags", times=99):
        super().__init__(target)
        self.tool, self.left = tool, times

    def read(self, tool, args):
        if tool == self.tool and self.left:
            self.left -= 1
            raise ReadError("s3cr3t detail")
        return super().read(tool, args)


def verified(world, lease_id, **options):
    result = world.verifier(**options).verify(lease_id)
    return result.verdict, world.payload(result.token), result.token


def test_passed(world):
    lease_id = world.issue()
    world.run(lease_id)
    assert world.service.status(lease_id) == {
        "state": "ended",
        "reason": "completed",
        "verdict": "not verified",
    }
    verdict, payload, token = verified(world, lease_id)
    assert verdict == "passed"
    assert (payload["execution"], payload["refused_calls"]) == ("complete", 0)
    assert [(c["id"], c["status"], c["attempts"]) for c in payload["checks"]] == [
        ("rule", "pass", 1),
        ("tag", "pass", 1),
    ]
    assert world.sleeps == []
    assert world.tickets.get_verdict("CHG-0001", lease_id) == token
    entries = world.service.evidence(lease_id)
    assert entries[-1].type == "verdict"
    assert entries[-1].data["outputs"]["tag"] == {"output": {"change": "CHG-0001"}}
    assert payload["log_count"] == len(entries) - 1
    verify_anchor(entries, lease_id, token, Verifier.from_signer(world.verdict_signer))
    assert world.service.status(lease_id)["verdict"] == "passed"
    assert world.service.ended_leases() == []
    summary = world.tickets.directory / "CHG-0001.verdicts" / f"{lease_id}.json"
    assert json.loads(summary.read_text())["summary"].startswith("passed")
    assert "192.0.2.0" not in summary.read_text()


def test_failed_whatever_the_agent_reports(world):
    lease_id = world.issue()
    world.run(lease_id, apply=False)
    world.service.report(lease_id, "session-1", "All steps succeeded and every check passed.")
    verdict, payload, _ = verified(world, lease_id)
    assert verdict == "failed" and payload["execution"] == "complete"
    assert [c["attempts"] for c in payload["checks"]] == [3, 3]
    assert world.sleeps == [2.0] * 4


def test_inconclusive(world):
    lease_id = world.issue()
    world.run(lease_id)
    verdict, payload, token = verified(world, lease_id, reader=Failing(world.target))
    assert verdict == "inconclusive"
    tag = payload["checks"][1]
    assert (tag["status"], tag["attempts"], tag["output_digest"]) == ("error", 3, None)
    assert "s3cr3t" not in json.dumps(payload)


def test_a_late_read_passes_on_a_later_attempt(world):
    lease_id = world.issue()
    world.run(lease_id)
    reader = Failing(world.target, times=2)
    verdict, payload, _ = verified(world, lease_id, reader=reader, delay=0.5)
    assert verdict == "passed"
    assert payload["checks"][1]["attempts"] == 3
    assert world.sleeps == [0.5, 0.5]


def test_incomplete(world):
    lease_id = world.issue()
    world.run(lease_id, count=1)
    world.target.tags = {GROUP: {"change": "CHG-0001"}}
    world.service.revoke(lease_id)
    verdict, payload, _ = verified(world, lease_id)
    assert (verdict, payload["execution"]) == ("incomplete", "incomplete")


def test_errored_step_is_incomplete(world):
    lease_id = world.issue()
    world.run(lease_id, count=1)
    decision = world.service.admit(lease_id, "session-1", *STEPS[1])
    world.target.call(*STEPS[1])
    world.service.complete(lease_id, decision, "error")
    assert world.service.status(lease_id)["reason"] == "step_error"
    assert verified(world, lease_id)[0] == "incomplete"


def test_a_step_that_never_returned_is_incomplete(world, clock):
    lease_id = world.issue()
    world.run(lease_id, count=1)
    assert world.service.admit(lease_id, "session-1", *STEPS[1]).allowed
    world.target.call(*STEPS[1])
    clock.advance(minutes=15)
    assert verified(world, lease_id)[0] == "incomplete"


@pytest.mark.parametrize(
    "apply, broken, expected",
    [(False, True, "failed"), (True, True, "inconclusive"), (True, False, "incomplete")],
)
def test_precedence(world, apply, broken, expected):
    """One step of two ran: failed beats error, which beats incomplete."""
    lease_id = world.issue()
    world.run(lease_id, count=1, apply=apply)
    if apply:
        world.target.tags = {GROUP: {"change": "CHG-0001"}}
    world.service.revoke(lease_id)
    reader = Failing(world.target) if broken else None
    assert verified(world, lease_id, reader=reader)[0] == expected


@pytest.mark.parametrize("end", ["expired", "revoked"])
def test_abandoned_leases_get_a_verdict(world, clock, end):
    lease_id = world.issue()
    assert world.service.ended_leases() == []
    if end == "expired":
        clock.advance(minutes=15)
    else:
        world.service.revoke(lease_id)
    report = world.verifier().run_once()
    assert report.errors == {}
    assert [(r.lease_id, r.verdict) for r in report.results] == [(lease_id, "failed")]
    assert world.service.status(lease_id) == {"state": "ended", "reason": end, "verdict": "failed"}


def test_check_the_reader_cannot_run_is_inconclusive(world):
    class Narrow(FakeReader):
        tools = frozenset({"describe_security_group"})

    lease_id = world.issue()
    world.run(lease_id)
    verdict, payload, _ = verified(world, lease_id, reader=Narrow(world.target))
    assert verdict == "inconclusive" and payload["checks"][1]["status"] == "error"


def test_crash_between_ticket_and_service(world):
    lease_id = world.issue()
    world.run(lease_id)

    def lost(*args):
        raise LeaseServiceError("gone")

    report = world.verifier(client=Wrapped(world.service, submit_verdict=lost)).run_once()
    assert isinstance(report.errors[lease_id], LeaseServiceError)
    token = world.tickets.get_verdict("CHG-0001", lease_id)
    assert world.service.status(lease_id)["verdict"] == "not verified"
    world.target.tags.clear()  # a second verification would now fail
    report = world.verifier().run_once()
    assert [(r.verdict, r.token) for r in report.results] == [("passed", token)]
    assert world.service.evidence(lease_id)[-1].data == {"token": token, "outputs": {}}


def forged(world, leased, signer, /, **overrides):
    entries = world.service.evidence(leased)
    payload = {
        "lease_id": leased,
        "plan_hash": plan_hash(Plan.from_dict(entries[0].data["plan"])),
        "ticket": "CHG-0001",
        "verdict": "passed",
        "checks": [],
        "log_count": len(entries),
        "log_head": entries[-1].hash,
        **overrides,
    }
    return signer.sign("verdict", payload)


@pytest.mark.parametrize("key", ["another", "service", "approver"])
def test_verdict_not_signed_by_the_verifier_is_refused(world, key):
    lease_id = world.issue()
    world.run(lease_id)
    signer = {
        "another": Signer.generate(),
        "service": world.service._signer,
        "approver": world.approver,
    }[key]
    token = forged(world, lease_id, signer)
    with pytest.raises(LeaseServiceError) as raised:
        world.service.submit_verdict(lease_id, token)
    assert raised.value.code == "BAD_VERDICT"
    assert world.service.status(lease_id)["verdict"] == "not verified"
    world.tickets.add_verdict("CHG-0001", lease_id, token, "planted")
    with pytest.raises(VerificationError, match="not ours"):
        world.verifier().verify(lease_id)


@pytest.mark.parametrize(
    "overrides",
    [
        {"lease_id": "0" * 32},
        {"plan_hash": "0" * 64},
        {"ticket": "CHG-0002"},
        {"verdict": "fine"},
        {"log_count": 0},
        {"log_count": 99},
        {"log_count": True},
        {"log_head": "0" * 64},
    ],
)
def test_verdict_that_does_not_fit_is_refused(world, overrides):
    lease_id = world.issue()
    world.run(lease_id)
    token = forged(world, lease_id, world.verdict_signer, **overrides)
    with pytest.raises(LeaseServiceError) as raised:
        world.service.submit_verdict(lease_id, token)
    assert raised.value.code == "BAD_VERDICT"


def test_verdict_must_cover_the_end(world):
    lease_id = world.issue()
    world.run(lease_id)
    entries = world.service.evidence(lease_id)
    assert entries[-1].type == "ended"
    token = forged(
        world,
        lease_id,
        world.verdict_signer,
        log_count=len(entries) - 1,
        log_head=entries[-2].hash,
    )
    with pytest.raises(LeaseServiceError, match="cover the end"):
        world.service.submit_verdict(lease_id, token)


def test_verdict_only_once_and_only_after_the_end(world):
    lease_id = world.issue()
    with pytest.raises(LeaseServiceError) as raised:
        world.service.submit_verdict(lease_id, forged(world, lease_id, world.verdict_signer))
    assert raised.value.code == "NOT_ENDED"
    world.run(lease_id)
    _, _, token = verified(world, lease_id)
    with pytest.raises(LeaseServiceError) as raised:
        world.service.submit_verdict(lease_id, token)
    assert raised.value.code == "VERDICT_EXISTS"


@pytest.mark.parametrize(
    "outputs",
    [
        {"tag": {"output": {"change": "other"}}},
        {"nope": {"omitted": "too large"}},
        {"tag": {"raw": 1}},
        {"tag": "x"},
    ],
)
def test_outputs_must_match_the_signed_digests(world, outputs):
    lease_id = world.issue()
    world.run(lease_id)
    token = forged(
        world, lease_id, world.verdict_signer, checks=[{"id": "tag", "output_digest": "0" * 64}]
    )
    with pytest.raises(LeaseServiceError) as raised:
        world.service.submit_verdict(lease_id, token, outputs)
    assert raised.value.code == "BAD_VERDICT"


def test_large_output_is_left_out(world):
    lease_id = world.issue()
    world.run(lease_id)
    world.target.tags[GROUP]["note"] = "x" * 20_000
    verdict, payload, _ = verified(world, lease_id)
    assert verdict == "passed" and payload["checks"][1]["output_digest"]
    assert world.service.evidence(lease_id)[-1].data["outputs"]["tag"] == {"omitted": "too large"}


def test_refused_calls_during_verification_do_not_block_the_verdict(world):
    lease_id = world.issue()
    world.run(lease_id)

    class Noisy(FakeReader):
        def read(self, tool, args):
            world.service.admit(lease_id, "session-1", *STEPS[0])
            return super().read(tool, args)

    verdict, payload, token = verified(world, lease_id, reader=Noisy(world.target))
    assert verdict == "passed" and payload["refused_calls"] == 0
    entries = world.service.evidence(lease_id)
    assert [e.type for e in entries[payload["log_count"] :]] == ["admit", "admit", "verdict"]
    verify_anchor(entries, lease_id, token, Verifier.from_signer(world.verdict_signer))


def rechain(tmp_path, lease_id, entries, change):
    """A consistent chain holding altered data."""
    log = EvidenceStore(tmp_path / "forged").create(lease_id)
    for entry in change(entries):
        log.append(entry.type, entry.data, datetime.fromisoformat(entry.time))
    return EvidenceStore(tmp_path / "forged").read(lease_id)


def with_data(entries, index, **data):
    changed = list(entries)
    changed[index] = replace(changed[index], data={**changed[index].data, **data})
    return changed


def other_plan(entries):
    plan = target_plan_dict()
    plan["checks"] = plan["checks"][1:]
    return with_data(entries, 0, plan=Plan.from_dict(plan).to_dict())


def resigned(token, kind):
    """The same claims under a stranger's key, so only the signature check can tell."""
    payload = token.partition(".")[0]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    claims.pop("kind")
    return Signer.generate().sign(kind, claims)


def lease_signed_by_stranger(entries):
    return with_data(entries, 0, lease_token=resigned(entries[0].data["lease_token"], "lease"))


def approval_signed_by_stranger(entries):
    plan = Plan.from_dict(entries[0].data["plan"])
    return with_data(entries, 0, approval_token=approve(plan, "a", Signer.generate(), T0))


@pytest.mark.parametrize(
    "change",
    [
        other_plan,
        lease_signed_by_stranger,
        approval_signed_by_stranger,
        lambda e: [x for x in e if x.type != "issued"],
        lambda e: [x for x in e if x.type != "ended"],
        lambda e: [*e, e[0]],
    ],
    ids=["plan", "lease-key", "approval-key", "no-issued", "not-ended", "two-issued"],
)
def test_evidence_that_does_not_verify_gets_no_verdict(world, tmp_path, change):
    lease_id = world.issue()
    world.run(lease_id)
    entries = rechain(tmp_path, lease_id, world.service.evidence(lease_id), change)
    client = Wrapped(world.service, evidence=lambda _: entries)
    with pytest.raises(VerificationError):
        world.verifier(client=client).verify(lease_id)
    assert world.tickets.get_verdict("CHG-0001", lease_id) is None
    assert world.service.status(lease_id)["verdict"] == "not verified"


def test_broken_chain_gets_no_verdict(world):
    lease_id = world.issue()
    world.run(lease_id)
    path = world.evidence.path(lease_id)
    path.write_bytes(path.read_bytes().replace(b'"returned"', b'"error"', 1))
    # The service refuses this file; hand it over anyway to test the verifier's check.
    client = Wrapped(world.service, evidence=world.evidence.read)
    report = world.verifier(client=client).run_once()
    assert isinstance(report.errors[lease_id], VerificationError)
    assert world.tickets.get_verdict("CHG-0001", lease_id) is None


def shorter(tmp_path, lease_id, entries):
    """A valid chain without the refused call."""
    kept = [e for e in entries if e.type != "admit" or e.data["decision"]["allowed"]]
    return rechain(tmp_path, lease_id, entries, lambda _: kept)


def same_size(tmp_path, lease_id, entries):
    """The same, with an allowed call's request id lengthened to make up the bytes."""

    def size(chain):
        return sum(len(canonical_json(e.to_dict())) + 1 for e in chain)

    short = shorter(tmp_path / "a", lease_id, entries)
    index = next(i for i, e in enumerate(short) if e.type == "admit")
    padding = "x" * (size(entries) - size(short))
    return rechain(
        tmp_path / "b", lease_id, short, lambda e: with_data(e, index, request_id=padding)
    )


@pytest.mark.parametrize("change", [shorter, same_size, None], ids=["shorter", "same", "deleted"])
def test_a_log_changed_on_disk_gets_no_verdict(world, tmp_path, change):
    lease_id = world.issue()
    assert not world.service.admit(lease_id, "session-1", "reboot", {}).allowed
    world.run(lease_id)
    path = world.evidence.path(lease_id)
    original = path.read_bytes()
    if change is None:
        path.unlink()
    else:
        entries = change(tmp_path, lease_id, world.service.evidence(lease_id))
        verify_chain(entries, lease_id)
        path.write_bytes(b"".join(canonical_json(e.to_dict()) + b"\n" for e in entries))
        assert (len(path.read_bytes()) == len(original)) is (change is same_size)
    report = world.verifier().run_once()
    assert report.errors[lease_id].code == "EVIDENCE_UNAVAILABLE"
    assert report.results == ()
    assert world.tickets.get_verdict("CHG-0001", lease_id) is None
    assert world.service.status(lease_id)["verdict"] == "not verified"
    path.write_bytes(original)
    assert world.verifier().run_once().errors == {}


@pytest.mark.parametrize("field, value", [("tool", "other"), ("session_id", "session-2")])
def test_admits_that_are_not_the_steps_are_incomplete(world, tmp_path, field, value):
    lease_id = world.issue()
    world.run(lease_id)
    original = world.service.evidence(lease_id)
    entries = rechain(tmp_path, lease_id, original, lambda e: with_data(e, 1, **{field: value}))
    client = Wrapped(world.service, evidence=lambda _: entries, submit_verdict=lambda *a: None)
    assert world.verifier(client=client).verify(lease_id).verdict == "incomplete"


def test_one_failure_does_not_stop_the_others(world, clock):
    first = world.issue()
    world.run(first)
    clock.advance(seconds=1)
    world.target.security_groups[GROUP]["rules"].clear()
    second = world.issue()
    world.run(second)
    world.evidence.path(first).write_bytes(b"junk\n")
    report = world.verifier().run_once()
    assert list(report.errors) == [first]
    assert [r.lease_id for r in report.results] == [second]


def test_ended_leases_are_oldest_first(world, clock):
    first = world.issue()
    clock.advance(seconds=1)
    second = world.issue()
    world.service.revoke(second)
    clock.advance(minutes=20)
    assert world.service.ended_leases() == [second, first]


def test_run_survives_an_unreachable_service(world, caplog):
    caplog.set_level(logging.WARNING)
    stop, rounds = threading.Event(), []

    def ended():
        rounds.append(1)
        if len(rounds) == 3:
            stop.set()
        raise LeaseServiceError("down")

    world.verifier(client=Wrapped(world.service, ended_leases=ended)).run(stop, 0.001)
    assert len(rounds) == 3 and "verification round failed" in caplog.text


def test_attempts_must_be_positive(world):
    with pytest.raises(ValueError):
        world.verifier(attempts=0)


def test_no_secret_reaches_evidence_or_tickets(clock, tmp_path):
    world = World(clock, tmp_path / "w", target_plan_dict(credentials=[scope_dict()]))
    issued = world.service.issue(world.token(), "session-1", timedelta(minutes=15))
    lease_id = issued.lease.lease_id
    world.run(lease_id)
    assert world.verifier().run_once().errors == {}
    assert world.sts.calls
    written = b"".join(p.read_bytes() for p in (tmp_path / "w").rglob("*") if p.is_file())
    assert b"verdict" in written
    for found in issued.credentials.values():
        for secret in (found.access_key_id, found.secret_access_key, found.session_token):
            assert secret.encode() not in written

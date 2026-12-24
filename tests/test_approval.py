import pytest

from attested_changes import (
    Approval,
    ApprovalError,
    Plan,
    SignatureError,
    Signer,
    Verifier,
    approve,
    plan_hash,
    verify_approval,
)
from conftest import T0, plan_dict, scope_dict, scoped_plan_dict


@pytest.fixture
def signer() -> Signer:
    return Signer.generate()


def test_approve_and_verify(signer):
    plan = Plan.from_dict(scoped_plan_dict())
    token = approve(plan, "approver@example.com", signer, T0)
    assert verify_approval(token, Verifier.from_signer(signer)) == Approval(
        plan_hash(plan), "CHG-0001", "approver@example.com", T0, ("tagger", "reader")
    )


def test_hash_covers_credentials(signer):
    bare = Plan.from_dict(plan_dict())
    empty = Plan.from_dict({**plan_dict(), "credentials": []})
    scoped = Plan.from_dict({**plan_dict(), "credentials": [scope_dict()]})
    wider = Plan.from_dict({**plan_dict(), "credentials": [scope_dict(actions=["ec2:*"])]})
    assert "credentials" not in empty.to_dict()
    assert plan_hash(bare) == plan_hash(empty)
    assert len({plan_hash(bare), plan_hash(scoped), plan_hash(wider)}) == 3


@pytest.mark.parametrize(
    "change",
    [{"approver": ""}, {"approved_at": T0.replace(tzinfo=None)}, {"scope": "tagger"}],
)
def test_validation(change):
    values = {"plan_hash": "h", "ticket": "CHG-0001", "approver": "a", "approved_at": T0}
    with pytest.raises(ApprovalError, match=next(iter(change))):
        Approval(**{**values, **change})


@pytest.mark.parametrize(
    "payload, match",
    [
        ({}, "exactly the keys"),
        (
            {"plan_hash": "h", "ticket": "t", "approver": "a", "approved_at": 1, "scope": []},
            "approved_at",
        ),
        (
            {
                "plan_hash": "h",
                "ticket": "t",
                "approver": "a",
                "approved_at": T0.isoformat(),
                "scope": "x",
            },
            "scope",
        ),
    ],
)
def test_signed_but_malformed_approval(signer, payload, match):
    with pytest.raises(ApprovalError, match=match):
        verify_approval(signer.sign("approval", payload), Verifier.from_signer(signer))


def test_another_kind_is_not_an_approval(signer):
    with pytest.raises(SignatureError):
        verify_approval(signer.sign("lease", {}), Verifier.from_signer(signer))

from datetime import UTC, datetime, timedelta

import pytest

from attested_changes import (
    ExecutionGate,
    FakeSts,
    Lease,
    LeaseService,
    Plan,
    PlanRegistry,
    Signer,
    Verifier,
    plan_hash,
)

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


class FakeClock:
    def __init__(self, now: datetime = T0) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: float) -> None:
        self.now += timedelta(**kwargs)


def plan_dict() -> dict:
    return {
        "ticket": "CHG-0001",
        "description": "Retire demo host",
        "steps": [
            {"id": "stop", "tool": "host.stop", "args": {"host": "a.example.com"}},
            {"id": "snapshot", "tool": "host.snapshot", "args": {"host": "a.example.com"}},
            {"id": "delete", "tool": "host.delete", "args": {"host": "a.example.com"}},
        ],
        "checks": [
            {
                "id": "gone",
                "tool": "host.describe",
                "args": {"host": "a.example.com"},
                "select": "Hosts",
                "expect": {"op": "absent"},
            }
        ],
    }


def make_lease(plan: Plan, **overrides) -> Lease:
    values = {
        "lease_id": "lease-1",
        "plan_hash": plan_hash(plan),
        "ticket": plan.ticket,
        "session_id": "session-1",
        "issued_at": T0,
        "expires_at": T0 + timedelta(minutes=15),
        "scope": ("demo:scope",),
    }
    return Lease(**{**values, **overrides})


@pytest.fixture
def plan() -> Plan:
    return Plan.from_dict(plan_dict())


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def gate(plan: Plan, clock: FakeClock) -> ExecutionGate:
    return ExecutionGate(plan, make_lease(plan), "session-1", clock)


ROLE = "arn:aws:iam::123456789012:role/demo-role"


def scope_dict(scope_id: str = "tagger", **overrides) -> dict:
    values = {
        "id": scope_id,
        "provider": "aws",
        "role_arn": ROLE,
        "actions": ["ec2:CreateTags", "ec2:Describe*"],
        "resources": ["arn:aws:ec2:us-east-1:123456789012:security-group/sg-0000demo"],
    }
    return {**values, **overrides}


def scoped_plan_dict() -> dict:
    return {
        **plan_dict(),
        "credentials": [scope_dict(), scope_dict("reader", resources=["*"])],
    }


def make_service(clock, *plans: Plan, minter="fake", **options):
    """A ``LeaseService`` over ``plans``, with the key that signs approvals."""
    registry = PlanRegistry()
    for item in plans:
        registry.add(item)
    approver = Signer.generate()
    if minter == "fake":
        minter = FakeSts(clock)
    service = LeaseService(
        registry, Verifier.from_signer(approver), Signer.generate(), minter, clock, **options
    )
    return service, approver, minter

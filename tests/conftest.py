from datetime import UTC, datetime, timedelta

import pytest

from attested_changes import ExecutionGate, Lease, Plan, plan_hash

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

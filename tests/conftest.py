import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from attested_changes import (
    ChangeVerifier,
    EvidenceStore,
    ExecutionGate,
    FakeReader,
    FakeSts,
    FileTickets,
    Lease,
    LeaseService,
    Plan,
    PlanRegistry,
    Signer,
    Verifier,
    approve,
    plan_hash,
)
from attested_changes.faketarget import FakeTarget

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


_service_root = None


@pytest.fixture(autouse=True)
def _service_files(tmp_path):
    """Where ``make_service`` puts a service's evidence logs and tickets."""
    global _service_root
    _service_root = tmp_path / "services"


def write_ticket(directory, ticket="CHG-0001", **overrides) -> None:
    values = {
        "id": ticket,
        "status": "approved",
        "window_start": "2020-01-01T00:00:00+00:00",
        "window_end": "2100-01-01T00:00:00+00:00",
    }
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{ticket}.json").write_text(json.dumps({**values, **overrides}))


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
    root = _service_root / uuid.uuid4().hex
    for item in plans:
        write_ticket(root / "tickets", item.ticket)
    defaults = {
        "evidence": EvidenceStore(root / "evidence"),
        "tickets": FileTickets(root / "tickets"),
        "verdict_verifier": Verifier.from_signer(Signer.generate()),
        "check_tools": frozenset(c.tool for item in plans for c in item.checks),
    }
    service = LeaseService(
        registry,
        Verifier.from_signer(approver),
        Signer.generate(),
        minter,
        clock,
        **{**defaults, **options},
    )
    return service, approver, minter


GROUP = "sg-0000demo"
RULE = {"port": 443, "cidr": "192.0.2.0/24"}
STEPS = (
    ("authorize_ingress", {"group_id": GROUP, **RULE}),
    ("tag_resource", {"resource_id": GROUP, "key": "change", "value": "CHG-0001"}),
)


def target_plan_dict(**extra) -> dict:
    """A plan over ``FakeTarget`` whose checks hold once both steps have run."""
    return {
        "ticket": "CHG-0001",
        "steps": [
            {"id": f"step-{i}", "tool": tool, "args": args}
            for i, (tool, args) in enumerate(STEPS, 1)
        ],
        "checks": [
            {
                "id": "rule",
                "tool": "describe_security_group",
                "args": {"group_id": GROUP},
                "select": "rules",
                "expect": {"op": "contains", "value": RULE},
            },
            {
                "id": "tag",
                "tool": "list_tags",
                "args": {"resource_id": GROUP},
                "select": "change",
                "expect": {"op": "equals", "value": "CHG-0001"},
            },
        ],
        **extra,
    }


class World:
    """Approval, lease service, fake target and verifier, wired as deployed."""

    def __init__(self, clock, root, plan=None):
        self.clock = clock
        self.plan = Plan.from_dict(plan or target_plan_dict())
        self.verdict_signer = Signer.generate()
        self.evidence = EvidenceStore(root / "evidence")
        self.tickets = FileTickets(root / "tickets")
        write_ticket(root / "tickets", self.plan.ticket)
        self.service, self.approver, self.sts = make_service(
            clock,
            self.plan,
            evidence=self.evidence,
            tickets=self.tickets,
            verdict_verifier=Verifier.from_signer(self.verdict_signer),
            check_tools=FakeReader.tools,
        )
        self.target = FakeTarget({GROUP: {"rules": []}})
        self.sleeps = []

    def token(self):
        return approve(self.plan, "approver@example.com", self.approver, self.clock())

    def issue(self) -> str:
        issued = self.service.issue(self.token(), "session-1", timedelta(minutes=15))
        return issued.lease.lease_id

    def run(self, lease_id, count=len(STEPS), apply=True, service=None):
        service = service or self.service
        for tool, args in STEPS[:count]:
            decision = service.admit(lease_id, "session-1", tool, args)
            assert decision.allowed, decision.message
            if apply:
                self.target.call(tool, args)
            service.complete(lease_id, decision, "returned")

    def verifier(self, client=None, reader=None, **options):
        return ChangeVerifier(
            client or self.service,
            reader or FakeReader(self.target),
            self.tickets,
            Verifier.from_signer(self.approver),
            Verifier.from_signer(self.service._signer),
            self.verdict_signer,
            self.clock,
            sleep=self.sleeps.append,
            **options,
        )

    def payload(self, token):
        return Verifier.from_signer(self.verdict_signer).verify(token, "verdict")


@pytest.fixture
def world(clock, tmp_path) -> World:
    return World(clock, tmp_path / "world")

"""attested-changes: approval-bound, lease-gated agent changes with read-back verification."""

from .canonical import canonical_json, sha256_hex
from .enforcer import (
    AdmitEvent,
    CallContext,
    CompleteEvent,
    Enforcer,
    InMemoryLeaseStore,
    LeaseStore,
    PlanRegistry,
)
from .gate import (
    Decision,
    ExecutionGate,
    GateError,
    RefusalCode,
    admit_without_lease,
    utc_now,
)
from .hashing import call_digest, plan_hash, step_digest
from .lease import Lease, LeaseError
from .plan import Check, Plan, PlanError, Predicate, Step

__version__ = "0.0.1"

__all__ = [
    "AdmitEvent",
    "CallContext",
    "Check",
    "CompleteEvent",
    "Decision",
    "Enforcer",
    "ExecutionGate",
    "GateError",
    "InMemoryLeaseStore",
    "Lease",
    "LeaseError",
    "LeaseStore",
    "Plan",
    "PlanError",
    "PlanRegistry",
    "Predicate",
    "RefusalCode",
    "Step",
    "admit_without_lease",
    "call_digest",
    "canonical_json",
    "plan_hash",
    "sha256_hex",
    "step_digest",
    "utc_now",
]

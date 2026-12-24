"""attested-changes: approval-bound, lease-gated agent changes with read-back verification."""

from .approval import Approval, ApprovalError, approve, verify_approval
from .canonical import canonical_json, sha256_hex
from .credentials import BotoSts, Credentials, FakeSts, MintError, StsMinter
from .enforcer import (
    AdmitEvent,
    Admitter,
    CallContext,
    CompleteEvent,
    Enforcer,
    InMemoryLeaseStore,
    LeaseStore,
    PlanRegistry,
    RemoteAdmitter,
)
from .gate import (
    Decision,
    DecisionError,
    ExecutionGate,
    GateError,
    RefusalCode,
    admit_without_lease,
    utc_now,
)
from .hashing import call_digest, plan_hash, step_digest
from .lease import Lease, LeaseError
from .leaseservice import (
    IssueCode,
    IssuedLease,
    LeaseIssueError,
    LeaseService,
    LeaseServiceError,
)
from .plan import Check, CredentialScope, Plan, PlanError, Predicate, Step
from .signing import KeyFormatError, SignatureError, Signer, Verifier

__version__ = "0.0.1"

__all__ = [
    "AdmitEvent",
    "Admitter",
    "Approval",
    "ApprovalError",
    "BotoSts",
    "CallContext",
    "Check",
    "CompleteEvent",
    "CredentialScope",
    "Credentials",
    "Decision",
    "DecisionError",
    "Enforcer",
    "ExecutionGate",
    "FakeSts",
    "GateError",
    "InMemoryLeaseStore",
    "IssueCode",
    "IssuedLease",
    "KeyFormatError",
    "Lease",
    "LeaseError",
    "LeaseIssueError",
    "LeaseService",
    "LeaseServiceError",
    "LeaseStore",
    "MintError",
    "Plan",
    "PlanError",
    "PlanRegistry",
    "Predicate",
    "RefusalCode",
    "RemoteAdmitter",
    "SignatureError",
    "Signer",
    "Step",
    "StsMinter",
    "Verifier",
    "admit_without_lease",
    "approve",
    "call_digest",
    "canonical_json",
    "plan_hash",
    "sha256_hex",
    "step_digest",
    "utc_now",
    "verify_approval",
]

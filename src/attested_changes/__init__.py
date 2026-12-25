"""attested-changes: approval-bound, lease-gated agent changes with read-back verification."""

from .approval import Approval, ApprovalError, approve, verify_approval
from .canonical import canonical_json, sha256_hex
from .checks import CheckResult, CheckStatus, Verdict, compile_select, evaluate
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
from .evidence import (
    Entry,
    EvidenceError,
    EvidenceLog,
    EvidenceStore,
    verify_anchor,
    verify_chain,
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
from .readers import AwsReader, CheckReader, FakeReader, ReadError, ReadRefused
from .signing import KeyFormatError, SignatureError, Signer, Verifier
from .tickets import FileTickets, TicketError, TicketReader, TicketRecord, TicketWriter
from .verifier import ChangeVerifier, RunReport, VerificationError, VerificationResult

__version__ = "0.0.1"

__all__ = [
    "AdmitEvent",
    "Admitter",
    "Approval",
    "ApprovalError",
    "AwsReader",
    "BotoSts",
    "CallContext",
    "ChangeVerifier",
    "Check",
    "CheckReader",
    "CheckResult",
    "CheckStatus",
    "CompleteEvent",
    "CredentialScope",
    "Credentials",
    "Decision",
    "DecisionError",
    "Enforcer",
    "Entry",
    "EvidenceError",
    "EvidenceLog",
    "EvidenceStore",
    "ExecutionGate",
    "FakeReader",
    "FakeSts",
    "FileTickets",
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
    "ReadError",
    "ReadRefused",
    "RefusalCode",
    "RemoteAdmitter",
    "RunReport",
    "SignatureError",
    "Signer",
    "Step",
    "StsMinter",
    "TicketError",
    "TicketReader",
    "TicketRecord",
    "TicketWriter",
    "Verdict",
    "VerificationError",
    "VerificationResult",
    "Verifier",
    "admit_without_lease",
    "approve",
    "call_digest",
    "canonical_json",
    "compile_select",
    "evaluate",
    "plan_hash",
    "sha256_hex",
    "step_digest",
    "utc_now",
    "verify_anchor",
    "verify_approval",
    "verify_chain",
]

"""Signed approval of one plan hash (decision D).

Enforced: the signature binds approver, time, ticket and ``plan_hash``, which
covers the steps, checks and credential scopes. Not enforced here: who may
approve (any holder of the signing key can name any approver), the ticket's
state, and expiry, which the lease service applies.
"""

from dataclasses import dataclass, fields
from datetime import datetime, timedelta

from .hashing import plan_hash
from .plan import Plan
from .signing import Signer, Verifier

_KIND = "approval"
_TEXT_FIELDS = ("plan_hash", "ticket", "approver")


class ApprovalError(ValueError):
    """An approval is malformed; the message names the offending field."""


@dataclass(frozen=True)
class Approval:
    """What one approver signed. ``scope`` is the plan's credential scope ids."""

    plan_hash: str
    ticket: str
    approver: str
    approved_at: datetime
    scope: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Refuse empty text, a naive or non-UTC time and non-string scope."""
        for name in _TEXT_FIELDS:
            value = getattr(self, name)
            if type(value) is not str or not value:
                raise ApprovalError(f"{name}: must be a non-empty string")
        at = self.approved_at
        if not isinstance(at, datetime) or at.utcoffset() != timedelta(0):
            raise ApprovalError("approved_at: must be a timezone-aware UTC datetime")
        if type(self.scope) not in (tuple, list) or any(
            type(s) is not str or not s for s in self.scope
        ):
            raise ApprovalError("scope: must be a sequence of non-empty strings")
        object.__setattr__(self, "scope", tuple(self.scope))


def scope_ids(plan: Plan) -> tuple[str, ...]:
    """The plan's credential scope ids, in plan order."""
    return tuple(scope.id for scope in plan.credentials)


def approve(plan: Plan, approver: str, signer: Signer, at: datetime) -> str:
    """Return a signed approval of exactly this plan."""
    approval = Approval(plan_hash(plan), plan.ticket, approver, at, scope_ids(plan))
    return signer.sign(
        _KIND,
        {
            **{name: getattr(approval, name) for name in _TEXT_FIELDS},
            "approved_at": approval.approved_at.isoformat(),
            "scope": list(approval.scope),
        },
    )


def verify_approval(token: str, verifier: Verifier) -> Approval:
    """Refuses a bad token (``SignatureError``) or a bad approval (``ApprovalError``).

    Says nothing about age or reuse.
    """
    payload = verifier.verify(token, _KIND)
    names = tuple(f.name for f in fields(Approval))
    if sorted(payload) != sorted(names):
        raise ApprovalError(f"approval: must hold exactly the keys {', '.join(names)}")
    if type(payload["approved_at"]) is not str:
        raise ApprovalError("approved_at: must be an ISO 8601 string")
    try:
        payload["approved_at"] = datetime.fromisoformat(payload["approved_at"])
    except ValueError as exc:
        raise ApprovalError(f"approved_at: {exc}") from exc
    if type(payload["scope"]) is not list:
        raise ApprovalError("scope: must be a list")
    return Approval(**payload)

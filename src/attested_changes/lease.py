"""Lease object. M1 does no signing; the gate trusts that the caller verified it."""

from dataclasses import dataclass, fields
from datetime import datetime, timedelta
from typing import Any

_TEXT_FIELDS = ("lease_id", "plan_hash", "ticket", "session_id")
_TIME_FIELDS = ("issued_at", "expires_at")


class LeaseError(ValueError):
    """A lease is malformed; the message names the offending field."""


@dataclass(frozen=True)
class Lease:
    """A single-plan, single-session grant with a validity window."""

    lease_id: str
    plan_hash: str
    ticket: str
    session_id: str
    issued_at: datetime
    expires_at: datetime
    scope: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Refuse empty text, naive or non-UTC times, an empty window and non-string scope."""
        for name in _TEXT_FIELDS:
            value = getattr(self, name)
            if type(value) is not str or not value:
                raise LeaseError(f"{name}: must be a non-empty string")
        for name in _TIME_FIELDS:
            value = getattr(self, name)
            if not isinstance(value, datetime) or value.utcoffset() != timedelta(0):
                raise LeaseError(f"{name}: must be a timezone-aware UTC datetime")
        if self.expires_at <= self.issued_at:
            raise LeaseError("expires_at: must be after issued_at")
        if type(self.scope) not in (tuple, list) or any(type(s) is not str for s in self.scope):
            raise LeaseError("scope: must be a sequence of strings")
        object.__setattr__(self, "scope", tuple(self.scope))

    def is_valid_at(self, now: datetime) -> bool:
        """True from ``issued_at`` (inclusive) until ``expires_at`` (exclusive)."""
        return self.issued_at <= now < self.expires_at

    @classmethod
    def from_dict(cls, d: Any) -> "Lease":
        """Refuse unknown or missing keys, wrong types and unparseable times."""
        if type(d) is not dict:
            raise LeaseError("lease: must be an object")
        names = tuple(f.name for f in fields(cls))
        unknown = [k for k in d if k not in names]
        if unknown:
            raise LeaseError(f"lease: unknown key(s): {', '.join(sorted(map(repr, unknown)))}")
        missing = [k for k in names if k not in d]
        if missing:
            raise LeaseError(f"lease: missing key(s): {', '.join(map(repr, missing))}")
        values = dict(d)
        for name in _TIME_FIELDS:
            if type(values[name]) is not str:
                raise LeaseError(f"{name}: must be an ISO 8601 string")
            try:
                values[name] = datetime.fromisoformat(values[name])
            except ValueError as exc:
                raise LeaseError(f"{name}: {exc}") from exc
        if type(values["scope"]) is not list:
            raise LeaseError("scope: must be a list")
        return cls(**values)

    def to_dict(self) -> dict:
        return {
            **{name: getattr(self, name) for name in _TEXT_FIELDS},
            **{name: getattr(self, name).isoformat() for name in _TIME_FIELDS},
            "scope": list(self.scope),
        }

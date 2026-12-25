"""Plan schema and validation.

The same checks run whether a plan is built from a dict or constructed
directly, so a ``Plan`` instance is always well formed. ``args`` and ``value``
are copied on the way in and out; the dicts held by an instance are still
ordinary mutable dicts, so consumers that must not see later edits (the gate)
take their own snapshot.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Literal, get_args

from .canonical import canonical_json, normalize_json

PredicateOp = Literal["equals", "contains", "count", "absent"]

_ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_TICKET_RE = re.compile(r"[A-Z][A-Z0-9]+-[0-9]+")
# ``*`` only as the last character of the action name; none in the service name.
_ACTION_RE = re.compile(r"[A-Za-z0-9-]+:(?:[A-Za-z0-9]+\*?|\*)")


class PlanError(ValueError):
    """A plan is malformed; the message names the offending field."""


def _json_value(value: Any, field: str) -> Any:
    """Refuse non-JSON values, NaN, infinity, lone surrogates and cycles."""
    try:
        canonical_json(value)
        return normalize_json(value)
    except (TypeError, ValueError, RecursionError) as exc:
        raise PlanError(f"{field}: {exc}") from exc


def _string(value: Any, field: str, *, empty_ok: bool = False) -> str:
    """Refuse non-strings, unencodable strings and, by default, empty strings."""
    if type(value) is not str:
        raise PlanError(f"{field}: must be a string")
    if not value and not empty_ok:
        raise PlanError(f"{field}: must not be empty")
    return _json_value(value, field)


def _identifier(value: Any, field: str) -> str:
    """Refuse ids that are not lowercase letters, digits and hyphens (max 64)."""
    if not _ID_RE.fullmatch(_string(value, field)):
        raise PlanError(f"{field}: bad id {value!r}")
    return value


def _args(value: Any, field: str) -> dict:
    """Refuse args that are not a JSON object."""
    if type(value) is not dict:
        raise PlanError(f"{field}: must be a JSON object")
    return _json_value(value, field)


def _keys(d: Any, field: str, required: Iterable[str], optional: Iterable[str] = ()) -> dict:
    """Refuse non-objects, unknown keys and missing keys."""
    if type(d) is not dict:
        raise PlanError(f"{field}: must be an object")
    required = tuple(required)
    unknown = [k for k in d if k not in required and k not in tuple(optional)]
    if unknown:
        raise PlanError(f"{field}: unknown key(s): {', '.join(sorted(map(repr, unknown)))}")
    missing = [k for k in required if k not in d]
    if missing:
        raise PlanError(f"{field}: missing key(s): {', '.join(map(repr, missing))}")
    return d


def _unique(ids: Iterable[str], field: str) -> None:
    """Refuse a repeated id."""
    seen: set[str] = set()
    for item in ids:
        if item in seen:
            raise PlanError(f"{field}: duplicate id {item!r}")
        seen.add(item)


@dataclass(frozen=True)
class Step:
    """One tool call with exact arguments."""

    id: str
    tool: str
    args: dict

    def __post_init__(self) -> None:
        _identifier(self.id, "step.id")
        _string(self.tool, "step.tool")
        object.__setattr__(self, "args", _args(self.args, "step.args"))

    @classmethod
    def from_dict(cls, d: Any, field: str = "step") -> "Step":
        """Refuse unknown or missing keys and invalid values."""
        _keys(d, field, ("id", "tool", "args"))
        try:
            return cls(id=d["id"], tool=d["tool"], args=d["args"])
        except PlanError as exc:
            raise PlanError(f"{field}: {exc}") from exc

    def to_dict(self) -> dict:
        return {"id": self.id, "tool": self.tool, "args": normalize_json(self.args)}


@dataclass(frozen=True)
class Predicate:
    """Expected result of a check. ``value`` must be None for ``absent``."""

    op: PredicateOp
    value: Any = None

    def __post_init__(self) -> None:
        if type(self.op) is not str or self.op not in get_args(PredicateOp):
            raise PlanError(f"expect.op: must be one of {', '.join(get_args(PredicateOp))}")
        if self.op == "absent" and self.value is not None:
            raise PlanError("expect.value: not allowed for op 'absent'")
        if self.op == "count" and (type(self.value) is not int or self.value < 0):
            raise PlanError("expect.value: must be a non-negative integer for op 'count'")
        object.__setattr__(self, "value", _json_value(self.value, "expect.value"))

    @classmethod
    def from_dict(cls, d: Any, field: str = "expect") -> "Predicate":
        """Refuse unknown keys, a missing op, or a missing value unless op is ``absent``."""
        _keys(d, field, ("op",), ("value",))
        if d["op"] != "absent" and "value" not in d:
            raise PlanError(f"{field}: missing key(s): 'value'")
        try:
            return cls(op=d["op"], value=d.get("value"))
        except PlanError as exc:
            raise PlanError(f"{field}: {exc}") from exc

    def to_dict(self) -> dict:
        if self.op == "absent":
            return {"op": self.op}
        return {"op": self.op, "value": normalize_json(self.value)}


@dataclass(frozen=True)
class Check:
    """A read-only call and the expected result, evaluated by ``checks`` after the lease ends."""

    id: str
    tool: str
    args: dict
    select: str
    expect: Predicate

    def __post_init__(self) -> None:
        _identifier(self.id, "check.id")
        _string(self.tool, "check.tool")
        object.__setattr__(self, "args", _args(self.args, "check.args"))
        _string(self.select, "check.select")
        if type(self.expect) is not Predicate:
            raise PlanError("check.expect: must be a Predicate")

    @classmethod
    def from_dict(cls, d: Any, field: str = "check") -> "Check":
        """Refuse unknown or missing keys and invalid values."""
        _keys(d, field, ("id", "tool", "args", "select", "expect"))
        expect = Predicate.from_dict(d["expect"], f"{field}.expect")
        try:
            return cls(
                id=d["id"], tool=d["tool"], args=d["args"], select=d["select"], expect=expect
            )
        except PlanError as exc:
            raise PlanError(f"{field}: {exc}") from exc

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "tool": self.tool,
            "args": normalize_json(self.args),
            "select": self.select,
            "expect": self.expect.to_dict(),
        }


def _strings(value: Any, field: str) -> tuple[str, ...]:
    """Refuse anything but a non-empty sequence of non-empty strings."""
    if type(value) not in (tuple, list) or not value:
        raise PlanError(f"{field}: must be a non-empty list")
    return tuple(_string(item, f"{field}[{i}]") for i, item in enumerate(value))


@dataclass(frozen=True)
class CredentialScope:
    """The target credentials a plan asks for: one role, narrowed by a session policy.

    The check is of shape only. Whether the role exists, or allows these actions,
    is decided by the provider when credentials are minted.
    """

    id: str
    provider: Literal["aws"]
    role_arn: str
    actions: tuple[str, ...]
    resources: tuple[str, ...]

    def __post_init__(self) -> None:
        """Refuse empty text, a provider other than ``aws``, bad actions or resources."""
        _string(self.id, "credential.id")
        if type(self.provider) is not str or self.provider != "aws":
            raise PlanError("credential.provider: must be 'aws'")
        _string(self.role_arn, "credential.role_arn")
        actions = _strings(self.actions, "credential.actions")
        for action in actions:
            if not _ACTION_RE.fullmatch(action):
                raise PlanError(f"credential.actions: bad action {action!r}")
        resources = _strings(self.resources, "credential.resources")
        for resource in resources:
            if resource != "*" and not resource.startswith("arn:"):
                raise PlanError(f"credential.resources: not an ARN or '*': {resource!r}")
        object.__setattr__(self, "actions", actions)
        object.__setattr__(self, "resources", resources)

    @classmethod
    def from_dict(cls, d: Any, field: str = "credential") -> "CredentialScope":
        """Refuse unknown or missing keys and invalid values."""
        names = ("id", "provider", "role_arn", "actions", "resources")
        _keys(d, field, names)
        for name in ("actions", "resources"):
            if type(d[name]) is not list:
                raise PlanError(f"{field}.{name}: must be a list")
        try:
            return cls(**{name: d[name] for name in names})
        except PlanError as exc:
            raise PlanError(f"{field}: {exc}") from exc

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "provider": self.provider,
            "role_arn": self.role_arn,
            "actions": list(self.actions),
            "resources": list(self.resources),
        }


@dataclass(frozen=True)
class Plan:
    """Ordered steps and checks bound to one change record."""

    ticket: str
    steps: tuple[Step, ...]
    checks: tuple[Check, ...]
    description: str = ""
    credentials: tuple[CredentialScope, ...] = ()

    def __post_init__(self) -> None:
        if not _TICKET_RE.fullmatch(_string(self.ticket, "ticket")):
            raise PlanError(f"ticket: bad ticket {self.ticket!r}")
        for name, kind in (("steps", Step), ("checks", Check), ("credentials", CredentialScope)):
            items = getattr(self, name)
            if type(items) not in (tuple, list) or any(type(i) is not kind for i in items):
                raise PlanError(f"{name}: must be a sequence of {kind.__name__}")
            _unique((i.id for i in items), name)
            object.__setattr__(self, name, tuple(items))
        if not self.steps:
            raise PlanError("steps: must contain at least one step")
        _string(self.description, "description", empty_ok=True)

    @classmethod
    def from_dict(cls, d: Any) -> "Plan":
        """Refuse unknown or missing keys, wrong types and invalid values.

        ``checks``, ``description`` and ``credentials`` may be omitted.
        """
        _keys(d, "plan", ("ticket", "steps"), ("checks", "description", "credentials"))
        steps, checks = d["steps"], d.get("checks", [])
        credentials = d.get("credentials", [])
        for name, items in (("steps", steps), ("checks", checks), ("credentials", credentials)):
            if type(items) is not list:
                raise PlanError(f"{name}: must be a list")
        return cls(
            ticket=d["ticket"],
            steps=tuple(Step.from_dict(s, f"steps[{i}]") for i, s in enumerate(steps)),
            checks=tuple(Check.from_dict(c, f"checks[{i}]") for i, c in enumerate(checks)),
            description=d.get("description", ""),
            credentials=tuple(
                CredentialScope.from_dict(c, f"credentials[{i}]")
                for i, c in enumerate(credentials)
            ),
        )

    def to_dict(self) -> dict:
        """Full form with every key present, so the hash does not depend on defaults.

        The one exception is ``credentials``, left out when empty so that plans
        without it keep the hash they had before the field existed.
        """
        d = {
            "ticket": self.ticket,
            "steps": [s.to_dict() for s in self.steps],
            "checks": [c.to_dict() for c in self.checks],
            "description": self.description,
        }
        if self.credentials:
            d["credentials"] = [c.to_dict() for c in self.credentials]
        return d

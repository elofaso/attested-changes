"""In-process stand-in for a cloud target. No network, no real identifiers."""

import copy
from dataclasses import replace
from typing import Any

from .enforcer import Admitter, CallContext
from .gate import Decision


class FakeTarget:
    """Security groups and resource tags held in memory."""

    def __init__(
        self,
        security_groups: dict[str, dict] | None = None,
        tags: dict[str, dict[str, str]] | None = None,
    ) -> None:
        self.security_groups = copy.deepcopy(security_groups or {})
        self.tags = copy.deepcopy(tags or {})
        self._tools = {
            f.__name__: f
            for f in (
                self.authorize_ingress,
                self.revoke_ingress,
                self.tag_resource,
                self.describe_security_group,
                self.list_tags,
            )
        }

    def authorize_ingress(self, group_id: str, port: int, cidr: str) -> dict:
        """Refuses an unknown group (``KeyError``) or a rule already present."""
        rules = self.security_groups[group_id]["rules"]
        rule = {"port": port, "cidr": cidr}
        if rule in rules:
            raise ValueError(f"rule already exists on {group_id}")
        rules.append(rule)
        return {}

    def revoke_ingress(self, group_id: str, port: int, cidr: str) -> dict:
        """Refuses an unknown group (``KeyError``) or a rule that is not there."""
        self.security_groups[group_id]["rules"].remove({"port": port, "cidr": cidr})
        return {}

    def tag_resource(self, resource_id: str, key: str, value: str) -> dict:
        self.tags.setdefault(resource_id, {})[key] = value
        return {}

    def describe_security_group(self, group_id: str) -> dict:
        """Refuses an unknown group (``KeyError``)."""
        return copy.deepcopy(self.security_groups[group_id])

    def list_tags(self, resource_id: str) -> dict:
        return dict(self.tags.get(resource_id, {}))

    def call(self, tool: str, args: dict[str, Any]) -> dict:
        """Run a tool by name; refuses an unknown one (``ValueError``)."""
        if tool not in self._tools:
            raise ValueError(f"unknown tool {tool!r}")
        return self._tools[tool](**args)


class GatedTarget:
    """A ``FakeTarget`` reachable only through an ``Admitter``."""

    def __init__(self, target: FakeTarget, enforcer: Admitter) -> None:
        self.target = target
        self.enforcer = enforcer

    def call(self, ctx: CallContext) -> dict | Decision:
        """Return the tool result, or the refusing ``Decision`` with no state touched.

        An admitted call that raises is recorded as ``error`` and re-raised; its
        step stays consumed.
        """
        # Private copy: what the target runs is what the gate digested.
        ctx = replace(ctx, args=copy.deepcopy(ctx.args))
        decision = self.enforcer.admit(ctx)
        if not decision.allowed:
            return decision
        try:
            result = self.target.call(ctx.tool, copy.deepcopy(ctx.args))
        except Exception as exc:
            self.enforcer.complete(ctx, decision, exc)
            raise
        self.enforcer.complete(ctx, decision, result)
        return result

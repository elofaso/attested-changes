"""Plan, step and call digests."""

from typing import Any

from .canonical import canonical_json, sha256_hex
from .plan import Plan, Step


def plan_hash(plan: Plan) -> str:
    """Digest of the whole plan: steps, checks, description and credential scopes.

    An empty ``credentials`` is left out of the canonical form, so a plan that
    declares none hashes as it did before the field existed. A plan that declares
    scopes hashes differently, so an approval of the hash covers them.
    """
    return sha256_hex(canonical_json(plan.to_dict()))


def call_digest(plan_hash: str, index: int, tool: str, args: dict[str, Any]) -> str:
    """Digest of an observed call at a position in a plan; raises on non-JSON args."""
    return sha256_hex(
        canonical_json({"plan_hash": plan_hash, "index": index, "tool": tool, "args": args})
    )


def step_digest(plan_hash: str, index: int, step: Step) -> str:
    """Digest a call must equal to match ``step``. The step id is not part of it."""
    return call_digest(plan_hash, index, step.tool, step.args)

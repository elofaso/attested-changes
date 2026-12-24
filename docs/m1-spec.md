# M1: plan schema, hashing, gate logic

Scope: a pure-Python library (`src/attested_changes/`), standard library only, Python 3.12+. No gateway, no network, no signing yet (signing is M3; the gate takes a lease object that a caller has already verified). Everything here must be deterministic and unit-tested.

## Modules

### `plan.py`
Dataclasses (frozen) and validation:

- `Step`: `id: str`, `tool: str`, `args: dict`. `id` unique within the plan, matches `^[a-z0-9][a-z0-9-]{0,63}$`.
- `Predicate`: `op: Literal["equals","contains","count","absent"]`, `value: Any` (unused for `absent`; an int for `count`).
- `Check`: `id: str`, `tool: str`, `args: dict`, `select: str` (a JMESPath expression; stored as text only in M1, not evaluated), `expect: Predicate`.
- `Plan`: `ticket: str` (e.g. `CHG-0001`, matches `^[A-Z][A-Z0-9]+-[0-9]+$`), `steps: tuple[Step, ...]` (at least one), `checks: tuple[Check, ...]` (may be empty), `description: str = ""`.
- `Plan.from_dict(d)` / `Plan.to_dict()`; `from_dict` raises `PlanError` (subclass of `ValueError`) with a message naming the field for: unknown keys, missing keys, wrong types, duplicate ids, empty steps, bad ticket, bad id, args not a JSON object, args containing non-JSON values (anything other than dict/list/str/int/float/bool/None), floats that are NaN or infinite.

### `canonical.py`
- `canonical_json(obj) -> bytes`: deterministic serialization following RFC 8785 (JCS) rules as far as the standard library allows: object keys sorted by UTF-16 code units (Python's default string sort is by code point; document the choice and use code-point order, with a test that pins it), no whitespace, `ensure_ascii=False`, UTF-8 output, integers as-is, floats via `repr` with `-0.0` normalized to `0`, booleans and null as JSON literals. Reject NaN/Infinity with `ValueError`.
- `sha256_hex(data: bytes) -> str`.

### `hashing.py`
- `plan_hash(plan: Plan) -> str`: `sha256_hex(canonical_json(plan.to_dict()))`. Pin a known plan and its hash in a test so accidental format changes fail loudly.
- `step_digest(plan_hash: str, index: int, step: Step) -> str`: `sha256_hex(canonical_json({"plan_hash": plan_hash, "index": index, "tool": step.tool, "args": step.args}))`.
- `call_digest(plan_hash: str, index: int, tool: str, args: dict) -> str`: same construction from an observed call, so a call matches a step iff digests are equal.

### `lease.py`
- `Lease` (frozen dataclass): `lease_id: str`, `plan_hash: str`, `ticket: str`, `session_id: str`, `issued_at: datetime` (aware, UTC), `expires_at: datetime` (aware, UTC), `scope: tuple[str, ...]` (opaque strings; unused by the gate in M1).
- `Lease.is_valid_at(now: datetime) -> bool`: `issued_at <= now < expires_at`.
- No signing or serialization in M1 beyond `to_dict`/`from_dict` mirroring Plan's style.

### `gate.py`
- `RefusalCode` (StrEnum): `NO_LEASE`, `LEASE_EXPIRED`, `LEASE_NOT_YET_VALID`, `LEASE_PLAN_MISMATCH`, `LEASE_SESSION_MISMATCH`, `STEP_MISMATCH`, `PLAN_COMPLETE`, `GATE_SEALED`.
- `Decision` (frozen dataclass): `allowed: bool`, `code: RefusalCode | None`, `step_index: int | None`, `step_id: str | None`, `expected_digest: str | None`, `observed_digest: str`, `message: str`.
- `ExecutionGate(plan: Plan, lease: Lease, session_id: str, clock: Callable[[], datetime] = utc_now)`:
  - Constructor computes `plan_hash` and refuses to construct (`GateError`) if `lease.plan_hash != plan_hash` or `lease.ticket != plan.ticket`.
  - `admit(tool: str, args: dict, session_id: str) -> Decision`: in order, check session matches the gate's session (`LEASE_SESSION_MISMATCH`), lease validity at `clock()` (`LEASE_NOT_YET_VALID` / `LEASE_EXPIRED`), gate not sealed (`GATE_SEALED`), plan not complete (`PLAN_COMPLETE`), then compare `call_digest` against the next unexecuted step (`STEP_MISMATCH` on difference). On allow, advance the cursor. Every decision, allowed or not, is appended to `gate.ledger` (tuple of `(datetime, Decision)`) in order.
  - Fail closed: any exception inside `admit` other than programming errors in the gate itself must not allow; wrap digest computation errors (e.g. non-JSON args) into a `STEP_MISMATCH` refusal with the error in `message`.
  - `seal()`: no further calls are admitted (`GATE_SEALED`); used after a refusal policy decides to stop, or after the last step. `is_complete` property: cursor == len(steps). `remaining` property: the steps not yet executed.
  - Refusals do not advance the cursor and do not seal by themselves; the caller decides (document this).
- `NO_LEASE` is returned by a module-level helper `admit_without_lease(tool, args) -> Decision` so a plugin has one shape for "no lease presented"; it never allows.

## Tests (`tests/`, pytest, no network)
At least: canonical JSON key order and float handling, NaN rejection; plan validation errors (each listed case); pinned plan hash; step and call digests equal for identical args and different for a changed arg, changed tool, changed index, changed plan_hash; lease validity boundaries (issued_at inclusive, expires_at exclusive); gate happy path through three steps to `is_complete`; out-of-order call refused and cursor unchanged; altered-args call refused; call after completion refused; expired lease refused mid-plan; wrong session refused; sealed gate refused; constructor mismatch raises; ledger records every decision in order; `admit_without_lease` never allows. Use a fake clock, never `sleep`.

## Conventions
- No third-party runtime dependencies in M1. `pytest` is the only dev dependency.
- Type hints throughout; `from __future__ import annotations` not needed on 3.12.
- Docstrings state what each check refuses and why, in one or two lines.
- Do not commit; leave changes in the working tree for review.

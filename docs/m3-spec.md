# M3 spec: approval, lease service, scoped AWS credentials

Implements architecture decisions D (Ed25519), I1 (cursor in the lease
service) and I2 (fake STS, real opt-in). Builds on M1 (`plan`, `hashing`,
`lease`, `gate`) and M2 (`enforcer`, `contextforge.plugin`). Everything here
is gateway-independent library code plus a small HTTP transport; the plugin
changes only in how it reaches the enforcer.

## Design goal line

Approval binds a human signature to `plan_hash`; a lease exists only for a
signed approval; step consumption happens once, in one process; target
credentials exist only inside a lease, scoped to the plan and expiring with
it. All enforced in code. Accepted gaps: calls not routed through the gateway;
an operator who gives the agent target credentials outside a lease.

## Dependencies

- Core gains `cryptography` (Ed25519). Keep every other module stdlib-only.
- New extra `aws = ["boto3"]`, imported only inside `credentials/aws_sts.py`'s
  real minter.
- Dev stays `pytest`.

## Modules

### `signing.py`

- `Signer` wraps an `Ed25519PrivateKey`; `Verifier` wraps the public key.
- `Signer.sign(kind: str, payload: dict) -> str` produces a compact token:
  `base64url(canonical_json({"kind": kind, **payload})) + "." + base64url(sig)`,
  no padding. The signed bytes are the canonical JSON bytes.
- `Verifier.verify(token: str, kind: str) -> dict` returns the payload or
  raises `SignatureError` (bad shape, bad base64, bad signature, wrong `kind`,
  payload not an object). It never partially trusts a token.
- Keys: `Signer.generate()`, `Signer.from_pem(bytes)`, `Verifier.from_pem`,
  `Verifier.from_signer`, and `public_pem()` for distribution. No key file
  handling beyond PEM bytes.

### `approval.py`

- `Approval` frozen dataclass: `plan_hash`, `ticket`, `approver`,
  `approved_at` (UTC datetime), `scope: tuple[str, ...]` (the credential
  scope ids the approver saw, see credentials). Validation like `Lease`:
  non-empty strings, aware UTC time.
- `approve(plan: Plan, approver: str, signer: Signer, at: datetime) -> str`
  computes `plan_hash` and scope from the plan and returns a signed token of
  kind `approval`.
- `verify_approval(token, verifier) -> Approval`.
- An approval has no expiry of its own; the lease service bounds it (below).

### `credentials/`

`credentials/__init__.py` exports the protocol; `credentials/scope.py` and
`credentials/aws_sts.py` hold the pieces.

- `Plan` gains an optional field `credentials: tuple[CredentialScope, ...] = ()`
  in `plan.py`. `CredentialScope`: `id`, `provider` (only `"aws"` for now),
  `role_arn`, `actions: tuple[str, ...]`, `resources: tuple[str, ...]`.
  Validation: non-empty strings, actions look like `service:Action`
  (one colon, no spaces, `*` allowed only as the trailing character of the
  action part), resources are `arn:` strings or `"*"`. The field is part of
  the canonical plan, so `plan_hash` and the approval cover it. Plans without
  it hash as before: the pinned M1 hash must not change, so omit the key from
  canonical output when the tuple is empty. State this in the spec of
  `hashing.plan_hash` and test it.
- `scope.py`: `session_policy(scope: CredentialScope) -> dict` builds an IAM
  policy document with one Allow statement per scope (actions, resources),
  version `2012-10-17`, nothing else. `session_name(lease_id, ticket) -> str`
  returns an STS-valid role session name (`[\w+=,.@-]{2,64}`), built from the
  ticket and the first 16 chars of the lease id, with invalid characters
  replaced by `-`.
- `Credentials` frozen dataclass: `access_key_id`, `secret_access_key`,
  `session_token`, `expiration` (UTC). `__repr__` and `__str__` show only the
  access key id and expiration; the secret and token never appear in repr,
  logs or exceptions.
- `StsMinter` protocol: `assume(role_arn, session_name, policy: dict,
  duration_seconds: int) -> Credentials`.
- `FakeSts(StsMinter)`: records every call (`calls` list of the arguments),
  returns credentials whose access key id starts with `ASIAFAKE`, secret
  `fake-secret-<n>`, token `fake-token-<n>`, expiration = `clock() +
  duration`. Takes a `clock` callable. Raises `MintError` if
  `duration_seconds` is outside 900..3600, mirroring STS, and if the policy
  serializes above 2048 characters (STS's packed-size limit is different, but
  a plain-length check keeps the fake honest about there being a limit; say so
  in a comment).
- `BotoSts(StsMinter)`: `boto3` imported inside `__init__`, with an error
  naming the `aws` extra when missing; calls `sts.assume_role` with
  `Policy=json.dumps(policy)` and `DurationSeconds`; maps the response into
  `Credentials`. Not unit-tested beyond construction failing without boto3.
- `tests/test_sts_integration.py`: skipped unless
  `ATTESTED_CHANGES_STS_ROLE_ARN` is set; then assumes the role through
  `BotoSts` with a one-statement policy and asserts the response shape and
  that the expiration is within the requested duration. Note in the test's
  docstring that it needs an AWS profile the owner controls.

### `leaseservice.py`

- `IssuedLease`: `lease` (the M1 `Lease`), `token` (signed lease, kind
  `lease`), `credentials: dict[str, Credentials]` keyed by scope id. The
  service returns this once, at issue; it does not store credentials.
- `LeaseService(registry: PlanRegistry, verifier: Verifier, signer: Signer,
  minter: StsMinter | None, clock, *, max_ttl=timedelta(hours=1),
  approval_max_age=timedelta(hours=24))`.
- `issue(approval_token, session_id, ttl) -> IssuedLease`:
  1. verify the approval token; `LeaseIssueError` with a code on any failure
     (`BAD_APPROVAL`, `APPROVAL_EXPIRED` when `approved_at + approval_max_age`
     is before now, `UNKNOWN_PLAN` when the hash is not in the registry,
     `TTL_TOO_LONG`, `APPROVAL_REUSED` when a lease was already issued for
     this approval token: one lease per approval, enforced by keeping the
     token's signature in a set).
  2. recompute the plan's scope ids and refuse with `SCOPE_MISMATCH` if they
     differ from the approval's.
  3. build `Lease(lease_id=uuid4 hex, plan_hash, ticket, session_id,
     issued_at=now, expires_at=now+ttl, scope=scope ids)`.
  4. mint credentials per scope with `duration_seconds = max(900,
     ceil(ttl))`, capped at 3600; with `minter=None` and a plan that declares
     scopes, refuse with `NO_MINTER`. A `MintError` propagates as
     `LeaseIssueError(MINT_FAILED)` and no lease is stored.
  5. store the lease and a fresh `ExecutionGate(plan, lease, session_id,
     clock)` in the service's own map, then return `IssuedLease`.
- `admit(lease_id, session_id, tool, args) -> Decision`: the central cursor.
  Unknown lease → `NO_LEASE` decision (reuse `gate.admit_without_lease` style
  construction); otherwise the lease's gate decides. Every decision is
  appended to `events` (the service keeps the same event shape as
  `Enforcer`, see below).
- `complete(lease_id, decision, outcome)` records the call result like
  `Enforcer.complete`.
- `revoke(lease_id)` seals the gate; later calls refuse `GATE_SEALED`.
- `events` property, read-only list.
- The service is single-process by design; guard its maps with one lock.

### `enforcer.py` changes

- Introduce protocol `Admitter` with `admit(ctx: CallContext) -> Decision`,
  `complete(ctx, decision, outcome)`, `refuse(ctx, code, message)` and
  `events`. `Enforcer` keeps its current behavior (in-process gates,
  `LeaseStore`) and satisfies it.
- New `RemoteAdmitter(client: LeaseServiceClient)`: forwards `admit` and
  `complete` to the service and returns its `Decision`; `refuse` is local
  (misconfiguration never reaches the service). If the client raises
  (connection refused, timeout, bad response), return a `Decision` refusing
  with new `RefusalCode.SERVICE_UNAVAILABLE` and record it locally: fail
  closed, never admit on error.

### `leaseservice_http.py`

Stdlib only (`http.server`, `json`, `urllib.request`), loopback use and the
demo; not a production server, say so in the module docstring.

- `serve(service: LeaseService, host="127.0.0.1", port=0) -> ThreadedServer`
  with `.port`, `.shutdown()`. Routes, JSON bodies:
  - `POST /v1/leases` `{approval_token, session_id, ttl_seconds}` →
    `201 {lease_id, token, expires_at, credentials: {scope_id: {...}}}`;
    `LeaseIssueError` → `409 {code, message}`; malformed → `400`.
  - `POST /v1/leases/{id}/admit` `{session_id, tool, args, request_id}` →
    `200` with the `Decision` serialized (all fields; `code` as its value).
  - `POST /v1/leases/{id}/complete` `{decision, outcome}` → `204`.
  - `POST /v1/leases/{id}/revoke` → `204`.
  - `GET /v1/events` → `200 [..]`.
  Bodies over 64 KiB → `413`. Unknown path → `404`. No auth in M3: record
  this as an M3 gap in the notes and todo (the gateway-to-service hop needs
  mutual auth before any real deployment).
- `LeaseServiceClient(base_url, timeout=2.0)` with `issue`, `admit`,
  `complete`, `revoke`, `events`, raising `LeaseServiceError` on transport or
  non-2xx errors (carrying `code` from a 409 body).
- `Decision` gains `to_dict()` / `from_dict()` in `gate.py`; round-trip
  tested.

### `contextforge/plugin.py` changes

- Config keys: `plans_dir` (as now) or `lease_service_url`; exactly one of
  the two. With `lease_service_url`, construct `RemoteAdmitter(
  LeaseServiceClient(url))`; with `plans_dir`, the existing in-process
  `Enforcer`. Everything else unchanged; the degraded path stays.
- Module docstring: the in-process mode is for tests and single-worker demos;
  `lease_service_url` is the deployment shape (I1).

## Tests

- `test_signing.py`: round trip; tampering any byte of payload or signature
  fails; wrong kind fails; wrong key fails; no padding; payload key order
  irrelevant to the signer (canonical).
- `test_approval.py`: approve/verify; approval covers `credentials` (plan with
  and without scopes hash differently; the M1 pinned hash is unchanged).
- `test_plan.py` additions: `CredentialScope` validation table.
- `test_scope.py`: policy document shape; session name validity across odd
  tickets; `Credentials` repr hides secrets.
- `test_leaseservice.py`: every `LeaseIssueError` code; one lease per
  approval; credentials minted per scope with the right duration and policy;
  `admit` consumes steps once across two "plugin instances" (two
  `RemoteAdmitter`s over one service: the second cannot replay step 1); revoke
  seals; expired lease refuses; events order.
- `test_leaseservice_http.py`: server in a thread; the whole flow over HTTP;
  409 codes; 400/404/413; connection refused → `SERVICE_UNAVAILABLE`.
- `test_contextforge_plugin.py` additions: `lease_service_url` mode end to end
  with the stub gateway and a live loopback service; both keys → degraded;
  neither → degraded.
- `test_end_to_end.py`: extend with approve → issue (FakeSts) → gated
  execution of the fake target → credentials expire with the lease.

Expected: all existing 182 pass unchanged, new ones added. Run
`.venv/bin/pytest -q tests`.

## Out of scope for M3

Verifier and evidence write-back (M4); auth on the HTTP hop; key rotation;
persistence of the service's state across restarts (in-memory; say so).

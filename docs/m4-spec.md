# M4 spec: evidence log, ticket adapter, verifier

Implements architecture decisions C (ticket adapter), E (hash-chained JSONL),
F (JMESPath plus typed predicates) and I3 to I6. Builds on M3 (`leaseservice`,
`leaseservice_http`, `signing`). Gateway-independent library code.

## Design goal line

An admitted call is on disk before it is allowed; a lease needs an approved
ticket and at least one check; the verdict comes from a separate identity
reading the target back, never from the agent or the lease service; the
verdict and the log's hash are signed and written to the ticket. All enforced
in code. Accepted gap: if no verifier is running there is no verdict, so an
ended lease reads "not verified" until it has one.

## Dependencies

Core gains `jmespath`. `boto3` stays in the `aws` extra, imported only when a
real client is built.

## Modules

### `evidence.py`

- One chain per lease, in `<dir>/<lease_id>.jsonl`, plus `<dir>/service.jsonl`
  for events with no lease (refused issues, calls naming an unknown lease).
- Entry: `{seq, time, type, data, prev, hash}`, one canonical JSON line.
  `hash` = SHA-256 of the canonical JSON of the other five fields. `prev` of
  entry 0 is the SHA-256 of a fixed version string plus the chain name, so a
  chain cannot be passed off as another lease's.
- `EvidenceLog(path, name)`: `append(type, data, at) -> Entry` writes, flushes
  and `fsync`s (file, and directory on creation) before returning. On failure
  raise `EvidenceError` and truncate back to the last good entry; if that
  fails too, refuse all later appends. Files are created exclusively, mode 0600.
  A `service.jsonl` that exists is verified and continued; one that does not
  verify is an error at construction.
- `EvidenceStore(dir)`: creates, finds and reads logs. A lease id is used as a
  file name only if it is 32 lowercase hex characters.
- `verify_chain(entries, name)` raises `EvidenceError` naming the first bad seq
  (changed, missing, reordered or duplicated entry, wrong name).
- `verify_anchor(entries, name, verdict_token, verifier)` verifies the chain,
  then that the signed `log_count` and `log_head` match the entry at that
  position. This is what detects a rewritten or truncated log.
- Never logged: credentials, the args of refused calls (digest only).

### `tickets.py`

- `TicketRecord`: `id`, `status`, `window_start`, `window_end` (aware UTC).
- `TicketReader` protocol: `get(ticket) -> TicketRecord`. `TicketWriter`
  protocol: `add_verdict(ticket, lease_id, token, summary)` and
  `get_verdict(ticket, lease_id) -> str | None`. The lease service gets only a
  reader. `TicketError` for missing, unreadable or malformed records.
- `FileTickets(dir)` implements both: `<ticket>.json` holds the record;
  `<ticket>.verdicts/<lease_id>.json` holds one verdict, created exclusively
  and never overwritten. Ticket ids are validated before use in a path.

### `checks.py`

- `evaluate(check, output) -> CheckResult` with status `pass`, `fail` or
  `error`, the selected value's digest and a message. Pure code.
- `equals`: canonical JSON equality, so `1`, `1.0`, `true` and `"1"` all
  differ. `contains`: a list with an equal element, or a string with that
  substring. `count`: a list of exactly that length; anything but a list,
  null included, is `fail`. `absent`: null or an empty list. A bad expression
  or an evaluation error is `error`.
- Document in the docstring: `absent` and `equals null` also pass when the
  path is misspelled, because JMESPath yields null; a filter with `count: 0`
  does not.
- `compile_select(select)` raises on a bad expression.

### `readers.py`

- `CheckReader` protocol: `tools: frozenset[str]` and `read(tool, args) -> Any`
  (JSON value). A tool outside `tools` raises `ReadRefused` without a call.
- `FakeReader(FakeTarget)`: `describe_security_group`, `list_tags` only.
- `AwsReader(credentials: Credentials | None, region, client_factory=None)`:
  an explicit table of read operations, named `service.operation`:
  `ec2.describe_security_groups`, `ec2.describe_tags`,
  `s3.get_bucket_tagging`, `s3.get_public_access_block`. Drops
  `ResponseMetadata`, turns datetimes into ISO strings, refuses other
  non-JSON values. A paginated or truncated reply (`NextToken`, `IsTruncated`)
  is an error: a check must not pass on a partial read.
- `tests/test_aws_reader_integration.py`: skipped unless
  `ATTESTED_CHANGES_VERIFIER_ROLE_ARN` is set; same pattern as the STS test.

### `leaseservice.py` changes

- Constructor gains required `evidence: EvidenceStore`, `tickets:
  TicketReader`, `verdict_verifier: Verifier`, `check_tools: frozenset[str]`.
  Refuse to construct (`ValueError`) if any two of the approval, service and
  verdict public keys are equal.
- At construction, read the used approvals back from the lease logs, so a restart
  does not free them. A log whose first entry does not verify stops the start.
- `issue` new refusals (`IssueCode`): `NO_CHECKS`; `UNCHECKABLE_PLAN` (a check
  tool outside `check_tools`, or a `select` that does not compile);
  `TICKET_UNAVAILABLE`, `TICKET_NOT_APPROVED` (status is not `approved`),
  `TICKET_OUTSIDE_WINDOW` (now, or the lease's end, falls outside the window);
  `EVIDENCE_UNAVAILABLE`. Every refusal is appended to `service.jsonl`, best
  effort, without the token.
- `issue` appends `issued` (plan, approval token, lease token) before minting.
  If minting fails, append `ended` with `mint_failed`; that lease never
  existed for callers and needs no verdict. The approval stays unused, as now.
- `admit` appends `admit` (request id, tool, decision, session id) under the
  lock before returning an allow. If the append fails: return a refusal with
  new `RefusalCode.EVIDENCE_UNAVAILABLE`, end the lease with
  `evidence_failure`. The step stays consumed. A refusal that cannot be logged
  is still a refusal and also ends the lease.
- `complete` appends `complete`; an append failure ends the lease and raises.
- A lease ends once, with `ended {reason}`: `completed` (last step returned),
  `step_error` (a step came back as `error`), `revoked`, `expired` (found
  lazily when leases are listed or read), `evidence_failure`. Ending seals the
  gate, except for `completed` and `expired`, where the gate already refuses
  and its own code is more useful. Calls refused after the end are still
  appended.
- `report(lease_id, session_id, text)`: stores the agent's own account as
  `agent_report`, once per lease, at most 4 KiB. Never read by the verifier.
- `ended_leases()`: ended, no verdict yet, oldest first.
- `evidence(lease_id)`: the lease's entries. `status(lease_id)`: `{state,
  reason, verdict}`, where verdict is `not verified` until one is accepted.
- `submit_verdict(lease_id, token, outputs)`: verify the signature (kind
  `verdict`), lease id, plan hash and ticket; require an ended lease with no
  verdict; require `log_head` to match the chain at `log_count` and to cover
  the `ended` entry (entries appended later do not invalidate it, or refused
  calls could block a verdict forever); check any `outputs` against the signed
  digests; append `verdict`.
- `CompleteEvent` gains `lease_id`, `step_index`, `step_id` (default None).

### `leaseservice_http.py` changes

`GET /v1/leases/ended`, `GET /v1/leases/{id}`, `GET /v1/leases/{id}/evidence`,
`POST /v1/leases/{id}/report`, `POST /v1/leases/{id}/verdict` (body limit 1 MiB
for this route only), with matching client methods. Events carry the new
completion fields. Existing routes keep their behavior.

### `verifier.py`

- `ChangeVerifier(client, reader, tickets, approval_verifier, lease_verifier,
  signer, clock, *, attempts=3, delay=2.0, sleep=time.sleep)`. `client` is the
  `LeaseServiceClient` or the service itself.
- `verify(lease_id)`:
  1. If the ticket already holds a verdict for this lease (a crash between the
     two writes), check it is our own signature for this lease and resubmit it.
  2. Fetch the evidence and trust none of it: verify the chain, the approval
     and lease signatures, and that the plan, lease and approval agree on
     `plan_hash` and ticket.
  3. Derive execution from the entries: complete only if every step was
     admitted once, in order, with its recomputed digest, and returned.
  4. Run every check through the reader, whatever the execution state. Retry
     `fail` and `error` up to `attempts` times (cloud reads are eventually
     consistent); the last attempt counts, the number of attempts is recorded.
  5. Verdict: `failed` if any check fails; else `inconclusive` if any check
     errored; else `incomplete` if execution was not complete; else `passed`.
  6. Sign (kind `verdict`): `lease_id`, `plan_hash`, `ticket`, `verdict`,
     `execution`, `refused_calls`, per-check id, status, message, attempts and
     output digest, `log_count`, `log_head`, `verified_at`.
  7. Write the token and a short summary to the ticket, then submit to the
     service with the raw outputs (each at most 16 KiB, else left out and
     marked). Raw outputs never go to the ticket.
- Evidence that does not verify gets no verdict: raise `VerificationError`; the
  lease stays "not verified".
- `run_once()` handles every ended lease, isolates failures per lease and
  returns results and errors. `run(stop: threading.Event, interval)` polls and
  survives an unreachable service.
- The verifier never receives lease credentials; its reader has its own.

## Tests

One file per new module, plus additions to `test_leaseservice.py`,
`test_leaseservice_http.py` and `test_end_to_end.py`. At least:

- Evidence: edit, delete, reorder, duplicate, swap of two leases' files;
  truncation and a full, rehashed rewrite pass `verify_chain` and fail
  `verify_anchor`; a failing `fsync` refuses the call; a write that fails
  halfway leaves a readable log.
- Ordering: a store whose append inspects state proves the entry exists before
  `admit` returns an allow.
- Every new `IssueCode`; equal keys refused at construction.
- Checks: a table of predicate and type cases, including the misspelled path.
- Readers: a mutating tool is refused with no call made; a truncated AWS reply
  is an error.
- Verifier: each verdict; precedence; agent report claiming success with a
  failed check gives `failed`; abandoned (expired) and revoked leases get a
  verdict; crash between ticket and service resubmits the same token; a forged
  verdict and one signed with the service's key are refused; refused calls
  arriving during verification do not block the verdict.
- End to end over HTTP: approve, issue, execute on the fake target, verify,
  verdict on the ticket and in the log, `verify_anchor` passes.
- No secret from `FakeSts` appears in any evidence or ticket file.

Existing tests change only where the constructor, or a plan without checks,
requires it. Run `.venv/bin/pytest -q tests`.

## Out of scope for M4

The open M3 gaps; Jira adapter; recovering leases after a service restart (their
logs stay readable but get no verdict); a command-line entry point for the
verifier process (M6); auth on the HTTP hop.

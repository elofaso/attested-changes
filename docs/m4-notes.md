# M4 notes: what the verifier and evidence log do not enforce

Spec: [m4-spec.md](m4-spec.md). What M4 does enforce: an admitted call is on disk
before it is allowed; a lease needs an approved ticket inside its window and at
least one check; the verdict is signed by a key that is neither the approver's nor
the lease service's, and signs the log's latest hash. The M3 gaps in
[m3-notes.md](m3-notes.md) stay open.

## Gaps

- **No verdict without a running verifier.** Nothing starts it, watches it or
  complains that it is missing. An ended lease reads `not verified` until then.
- **The log is unprotected until verification.** Whoever can write the directory
  can rewrite a chain consistently or cut its end off, and the verifier will sign
  what it finds. It checks the approval and lease signatures, but the admit,
  completion and end entries are the lease service's word only.
- **Only the signed part is anchored.** Entries after a verdict's `log_count`
  (later refused calls, a late report, the `verdict` entry) and all of
  `service.jsonl` rest on the chain alone. Anchoring also depends on someone
  running `verify_anchor` against the ticket's copy; nothing does so on its own.
- **A restart orphans leases.** Their logs stay readable on disk, but the service
  no longer serves them and they never get a verdict.
- **A failing disk can leave a lease without a verdict.** If the `ended` entry
  cannot be written, it is not retried, and the verifier refuses a log that does
  not show the end.
- **Ticket state is checked at issue only.** A ticket withdrawn or edited during
  the lease stops nothing, and the verifier does not reread it.
- **The verdict describes one moment.** Credentials can outlive the lease, so the
  target can change after it was read.
- **A call can still be in flight.** An expired or revoked lease is verified
  without waiting for the calls it admitted. The execution reads `incomplete`,
  and the checks may see the target before the change lands.
- **A misspelled path passes `absent` and `equals null`.** JMESPath yields null.
  A filtered `count: 0` fails instead.
- **A passing check does not show the steps caused the state.** Checks are
  whatever the approver signed; one that already held before the change passes.
- **`plans_dir` mode has no evidence log.** The in-process enforcer logs nothing
  and nothing verifies it.
- **No caller authentication.** Anyone who can reach the service and knows a lease
  id can read its evidence, which holds the plan, the approval and lease tokens
  and the check outputs. With the session id they can also file its one report.
- **Used approvals are only as safe as the logs.** A restarted service reads them
  back from the evidence directory. Whoever can delete a lease's log, or start the
  service on another directory, can use that approval again while it and the
  ticket's window are valid. A log whose first entry is damaged stops the service
  from starting; one cut off inside its first line is taken as never issued.
- **Logs and outputs are not redacted.** Allowed steps' arguments are in the
  stored plan, and check outputs are stored as read. Refused calls' arguments are
  not stored, only a digest.
- **Nothing bounds a log's size.** Each refused call appends an entry.
- **Outputs can be missing from the log.** One over 16 KiB, or past 768 KiB in
  total, is marked and left out. A verdict resubmitted after a crash carries none.
  The signed digests remain.
- **The ticket files are trusted.** Whoever can write them can approve a ticket,
  delete a verdict, or plant one that blocks the real verdict. The service accepts
  a signed verdict without checking that the ticket holds it.
- **A large or paginated AWS result is `inconclusive`.** The reader refuses a
  partial reply and does not follow pages. Its region is fixed when it is built.
- **Read-only is by table, not by permission.** The reader calls only its listed
  operations; whether its role can do more is the deployment's IAM policy.
- **The two read lists are configured separately.** If `check_tools` names a tool
  the verifier's reader lacks, the lease issues and the verdict is `inconclusive`.
- **One lock covers every lease's disk writes**, so a slow disk delays them all.

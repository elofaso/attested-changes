# M6 notes: what the commands, demo and control map do not do

Spec: [m6-spec.md](m6-spec.md).

## Commands

- **Separate keys, not separate people.** `verify` refuses the approver's or the
  service's key. Nothing can tell that one person holds all three.
- **Key files are not encrypted**, and the check covers the mode bits and owner only:
  not access lists, not the directories above the file.
- **`verify --once` exits 0 when no lease has ended**, even with leases still active.
  An exit code of 0 with no output is not a pass.
- **A reader outage can leave a lasting `inconclusive` verdict.** There is one verdict
  per lease and it is not replaced.
- **`verify --interval` repeats an error every round** for a lease it cannot verify,
  and a stop signal waits for the current round to end.
- **`--service-url` and `--reader-url` may point off this machine**, and plain
  `http` is accepted.
- **A plan with scopes under `--sts none` is refused at issue**, not when `serve`
  starts.
- **`--reader aws` and `--sts aws` have not been run** through the commands.
- **Long plan text can wrap in a terminal.** It cannot add a line to the output, but a
  wrapped line can look like one.

## Fake target

- It has no authentication: any local process that reaches the port can read it, and
  can call it with a live lease's ids. It is for the demo and tests only.

## Demo

- **The agent is a script.** The skipped step and the false report in part 3 are
  written into the demo. It shows what the controls do, not how often a model fails.
- **One script holds every key** and approves its own plans.
- **Headings and command annotations are fixed text.** Step, reply, read-back and
  verdict lines come from the running processes.
- **Part 3 depends on time.** Its lease lasts 3 seconds; on a machine too slow to make
  one call in that time the demo fails. It does not report a false success.
- **The GIF itself is not tested.** A test compares `demo.cast`, the recording it is
  rendered from, with the transcript. After a new recording someone has to render it
  again: `agg --theme github-dark --speed 0.5 --last-frame-duration 10 demo.cast demo.gif`.
- **SIGKILL leaves** the child processes and the temporary directory behind.

## Control map

- **Whether a mapping is a good fit is a judgment.** The test checks that components,
  attacks, counts and framework ids exist and agree, not that a control satisfies the
  requirement beside it, or that an attack exercises the component named.
- ISO/IEC 42001 controls are cited by number with this project's own descriptions,
  not checked against the paid text. The SI RMF 2.0 column follows a draft.

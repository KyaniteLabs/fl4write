# Failure loop — failure in, fix PR out

`fl4write/failure_loop.py` mechanizes one chain, in this order, with no human
step between the observed failure and the opened PR:

1. **Observe** — run `--cmd` at the exact `--head` commit in a checkout.
2. **Telemetry** — append one JSONL event to `FL4WRITE_TELEMETRY`
   (default `~/.fl4write/telemetry.jsonl`). The event carries the kind, repo,
   full head SHA, command, node id, event id and the first 40 lines of
   scrubbed output.
3. **Registry** — append one row to `BUG-SMELL-REGISTRY.md` below the
   `<!-- fl4write:generated-rows:begin -->` marker. The hand-written history
   above the marker is frozen; rows are append-only, one per event.
4. **Regression test** — generate
   `tests/test_regression_failure_<event_id>.py`, pinned to the same head SHA
   and command. For `test_failure` it re-runs exactly the recorded pytest node;
   for `guard_refusal` it asserts the loop refuses to fix the event.
5. **Fix PR** — commit the registry row and the generated test to
   `fl4write/failure-loop-<event_id>` and hand the failing file to the existing
   fix lane (`executor.attempt_fix`: model patch → sandboxed tests → PR). The
   PR targets the base branch the failure was recorded on. No new engine.

## Kinds

| kind | recorded | fix PR |
|---|---|---|
| `test_failure` | yes | yes, unless the failing path is guard/auth/merge |
| `guard_refusal` | yes, row marked `guardrail` | **never** — E2 owns that classifier |
| `merge_blocked` | yes | no (the merge gate is E2/P3's lane) |

## Scrubbing

The failure output passes through `scrub.controls` and
`scrub.redact_credentials` before it reaches the telemetry sink, the registry
or the transcript. Values forwarded into the failing command with
`--pass-env NAME` are additionally removed verbatim. Structured metadata
(repo, SHA, command) is validated, not free-form.

## Evidence

`tests/test_failure_loop.py` pins: secret absence from both sinks, the 40-line
cap, append-only rows, frozen history, shared head SHA + command between row
and generated test, the guardrail negative (zero fix-lane calls), the protected
path refusal, and a local end-to-end run at a real failing test.

The live chain (scratch branch → telemetry → row → generated test → bot PR) is
recorded on the kanban card that shipped this module. `--no-push` is the local
and test path; it stops after the row and the generated test.

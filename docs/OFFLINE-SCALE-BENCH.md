# Offline scale benchmark (issue #6, S1–S4)

`tools/offline-scale-bench.py` measures the scale questions in
[`QUALITY-LOOP.md`](QUALITY-LOOP.md) §5 that can be answered without a model, a
forge or a credential. It runs the repository's own code on the checked-in
configs and on seeded fixtures, refuses every socket, and prints one JSON
report.

It is an instrument, not a sign-off. Every timing it prints is bound to the
host and fixtures that produced it. Nothing it prints is a statement about
live capacity: `run-cycle.sh` now emits `cycle_repo`, `tiers --plan` now emits
`est_cycle_s` (defaulting to 900 s per due repo until `cycle_repo` history
exists), S1 staggering is jitter-safe, and S4 appends under `fcntl.flock`,
while L1 still needs the model lane.

## What it exercises

| Step | Production function | Input |
|---|---|---|
| fleet prologue | `config.load_config`, `forge_urls.is_github_base`, `writeguard.write_allowed` | the root `*.fl4write.yaml` (the runner's glob; dotfiles skipped) |
| plan | `tiers.due` → `tiers.classify`, `tiers._read_state`, `tiers._known_repos` | seeded state files under a scratch HOME |
| per-repo work | `config.load_config`, `static_checks.scan_text` | the two largest `fl4write/*.py` modules |
| S3 event | `telemetry.emit("cycle_repo", …)` | one per due repo per repeat |
| S4 writers | `telemetry.emit` | N threads, then N processes, behind one start instant |

The two `${…}` placeholders the tracked configs expand from
(`FL4WRITE_FORGEJO_API_BASE`, `FL4WRITE_MODEL_ENDPOINT`) are replaced with
loopback discard strings for the run and restored afterwards. Variables whose
name ends in `_TOKEN`, `_KEY`, `_SECRET` or `_PASSWORD` are removed from the
process environment while the run lasts; the loader's warnings about them are
counted (`credential_env_warnings`) and never printed.

## What it reports

Every number carries a label. `MEASURED` and `UNKNOWN` are two of the five
labels in [`QUALITY-LOOP.md`](QUALITY-LOOP.md) ("How to read a number");
`ESTIMATE` and `FIXTURE-LIMIT` are this bench's own, for numbers that
vocabulary has no label for. Nothing here is `VERIFIED`, and no bar binds on
any of these labels:

- **MEASURED** — computed by production code on this host just now:
  fleet counts (parsed, unparseable, parked by the write guard), tier counts,
  due counts, alert counts, plan latency (p50, max over `--plan-repeats`),
  per-repo work latency (p50/p80/p95/max), pooled wall (median over
  `--repeats`), throughput, the no-op control's wall, one serial pool=1 wall
  and the pool speedup derived from it, S1 gaps, S4 trials, network attempts.
- **ESTIMATE** — `s2_envelope`: the spec's formula applied to measured inputs
  (`due × p80 ÷ pool`), and the same with the spec's 900 s placeholder. This
  is the shape of S2, not S2.
- **FIXTURE-LIMIT / UNKNOWN** — the `limitations` list: host-bound timings,
  the offline-only work slice, threads where the runner uses processes,
  synthetic state, and the fact that nobody knows whether the production cron
  starts cycles late.

No repository name, config path or host path appears in the report. The
unparseable and parked configs are counted, not listed.

### Controls

- **No-op control**: the same due list through the same pool with an empty
  unit. Its wall is the harness overhead; subtract nothing by hand, read it
  beside the measured wall.
- **Serial baseline**: one pass at pool=1. `pool_speedup_s` is that wall
  divided by the pooled median wall. Per-unit p50/p95 are sampled under pool
  contention (GIL waits included) and are not a speedup measure. The speedup
  is meaningless when fewer repos are due than the pool has slots.

### S1 replay

The replay calls `tiers.due` for every hourly cycle of `--s1-hours` (default
168) on the largest scale's fleet and records each repo's longest gap between
consecutive due occurrences. It runs twice:

- `on_the_hour`: every cycle starts exactly on the hour.
- `start_jitter_<N>s`: every cycle starts up to `--s1-jitter-s` late
  (default 300), on a seeded schedule.

A repo violates the bound when its gap exceeds its tier's cadence plus one
cycle (7200 s hot, 18000 s warm, 90000 s cold). Parked configs are excluded
and reported as parked; a repo never scheduled is counted as `never_due`.

### S4 probe

`--emitters` writers (default 8) each append one `cycle_repo` line to a fresh
file. A trial passes only when the file holds exactly that many lines, every
line parses, and the repos are the expected ones. Threads first
(`--s4-trials`), then separate processes (`--s4-proc-trials`), each waiting
for one shared start instant so the appends collide.

## Run it

```sh
python3 tools/offline-scale-bench.py --repo . --out /tmp/scale.json
python3 tools/offline-scale-bench.py --repo . --quick          # smoke: seconds
python3 tools/offline-scale-bench.py --repo . --strict          # exit 2 on a failed check
```

`--repo` is required and must be the checkout root that holds the configs;
the script never guesses one and never reads `~/.fl4write`. Without
`--scratch`, everything it writes goes to a temp directory that is removed
on exit. `--strict` gates on the on-the-hour S1 bound, both S4 probes and
zero network attempts; the jittered replay is reported, never gated, until
someone decides whether it is a defect.

A default run took 39 s on a 10-core laptop-class host and stays inside the
runner's pool bound of 4; it does not use a GPU and is not a sustained load.

## Read a number from it

`tests/test_offline_scale_bench.py` pins the script's own behavior on a tiny
synthetic fleet: isolation of HOME and telemetry, the planner's three config
outcomes, the S1 bound on the hour, the window-skip under a late cycle (the
mechanism, with a hand-built schedule), S4 in both shapes, a torn line
counting as a failed trial, the ESTIMATE label, and the absence of names in
the output. No test asserts on wall-clock speed.

# Mutation testing

> ← [Back to docs README](README.md)

Denyx runs mutation testing on its security-critical core via
[`cargo-mutants`](https://mutants.rs/), locally rather than in CI (see
"Run locally, not in CI" below). The per-project configuration is
[`.cargo/mutants.toml`](../.cargo/mutants.toml). This doc covers what
the tool does, why we run it, and what to do when a mutant survives.

## What mutation testing actually measures

Line coverage answers "did this line execute under any test?"
Mutation testing answers a sharper question: "if I change the
*behaviour* of this line, does any test fail?"

The tool walks the source, generates "mutants" — small mechanical
edits to single expressions — and runs the test suite against each
one. Examples of mutants:

- replace `==` with `!=`
- replace `<=` with `<`
- replace `&&` with `||`
- delete a `!`
- replace a function body with `Default::default()`
- replace a `Vec::push(x)` with no-op

If the test suite **passes** with a mutant in place, that mutant
"survived" — meaning the tests don't actually verify the line's
behaviour. Surviving mutants are pointers to weak tests.

For ordinary code this overlaps heavily with line coverage. For a
**policy gate** the gap is the whole game: a test that calls
`policy.check_fs_read("/etc/passwd")` and asserts `result.is_err()`
covers the line, but might still pass if you flipped the path-glob
match operator — the test would still see *some* error, just for
the wrong reason. That's the failure mode mutation testing catches.

## Scope: only the security-critical files

`.cargo/mutants.toml` restricts the tool to three files:

| File                              | Why mutate it                                                                 |
|-----------------------------------|--------------------------------------------------------------------------------|
| `crates/policy/src/lib.rs`        | Every `Policy::check_*` decision routes through here. Wrong operator = bypass. |
| `crates/host/src/taint.rs`        | The IFC layer. A miscomputed transform = silent secret leak.                  |
| `crates/host/src/verifier.rs`     | The capability scanner. An off-by-one in word-boundary detection = bypass.    |

Run locally with `cargo mutants --list | wc -l` to check the current count.
The host adapters, shared effects, file operations, child supervision,
MCP server and CLI are outside this scope.

**Maintenance warning:** `.cargo/mutants.toml`'s `exclude_re` list
suppresses known-equivalent mutants using regexes anchored to an
exact `file:line`. Several in-code test-module comments in these
three files also cite exact line numbers ("this test targets line
N"). Both drift silently whenever one of these files grows or
shrinks above the cited line — this already happened once (every
anchor went stale when `verifier.rs` nearly tripled from the T6
static taint-propagation pass) and produced a wall of newly-"missed"
mutants that were actually already-triaged equivalents. See
`CLAUDE.md`'s "Maintenance duties": re-verify these anchors whenever
you touch `crates/policy/src/lib.rs`, `crates/host/src/taint.rs`, or
`crates/host/src/verifier.rs`.

## Run locally, not in CI

Mutation testing is too slow for PR-time, and too slow for
GitHub-hosted runners at all: at ~600 mutants and 50–150 s each, a
full run needs hours, past the point where hosted runners are
reaped, and even an 8-way sharded matrix did not complete reliably.
There is no CI workflow for it.

Run it locally (see "Running locally" below) after any change to one
of the three files in scope, and before a release. Triage is a
human-in-the-loop step either way.

## Reading a `cargo-mutants` report

The tool produces these files under `mutants-output/`:

| File              | Meaning                                                                |
|-------------------|------------------------------------------------------------------------|
| `caught.txt`      | Mutants the test suite caught. **The good outcome.**                   |
| `missed.txt`      | Mutants that survived. **Each line is a potential weak test.**         |
| `timeout.txt`     | Mutants whose test run exceeded the per-mutant timeout. These may reflect a loop or a slow machine. Report separately. |
| `unviable.txt`    | Mutants that didn't compile (type-system or borrow-check rejected the change). Uninteresting; ignore. |

A line in `missed.txt` looks like:

```
crates/policy/src/lib.rs:1234:42: replace == with != in check_fs_read
```

That tells you: line 1234, column 42, the mutator changed `==` to
`!=`, and the tests didn't notice.

## Triage: what to do with a surviving mutant

For each entry in `missed.txt`, decide:

1. **Real test gap.** The mutated behaviour is genuinely different,
   but no test exercised the change-sensitive case. Fix: add a
   targeted test that fails when the mutation is applied. The test
   case usually drops out of reading the mutant — *what input would
   make the original-vs-mutated branches diverge?*

2. **Equivalent mutant.** The mutated code is semantically
   identical to the original. Common patterns:
   - replacing `Vec::push(x)` with no-op when the resulting Vec is
     never read,
   - replacing a `> 0` check with `>= 0` when the underlying type
     can't be negative,
   - replacing `Some(x.clone())` with `Some(Default::default())`
     when `x` is itself `Default`-valued in tests.
   Fix: add a `# Equivalent mutant: …` comment and skip via the
   `examine_re` / `exclude_re` config knobs, or mark the function
   with `#[mutants::skip]` (cargo-mutants supports an attribute).

3. **Dead code.** No test exercises the function at all because
   nothing calls it. Fix: delete the function (or the unreachable
   branch). Either is the right answer; "add a test that asserts
   dead code stays dead" is rarely useful.

The acceptance bar for a Denyx PR is **no new surviving mutants in
the policy-gate decision functions** (the boolean classifiers and
the `check_*` methods on `Policy` — `requires_approval`,
`*_is_local_only`, `check_subprocess_command`,
`check_subprocess_argv_paths`, `check_env_read`, etc.). If a
run shows new survivors there, opening a fix PR is the next
step — same workflow as a failing test, just on a slower clock.

**Workspace-wide kill rate** is a softer target. Many helper
functions (`collect_concrete_prefixes`, `which_on_path`, the
`bwrap_argv` constructor, the various `as_str()` rendering
helpers) generate mutants whose surviving form doesn't represent a
security regression. Check the behavior of the changed function
and the callers before deciding that a survivor is equivalent.

## Baseline measured 2026-12-16

One Linux machine, cargo-mutants 27.0.0, eight isolated copies of a
development snapshot based on `6e0ac54`. This was a mid-review snapshot
with the filesystem and child-policy changes, before the shared effect
extraction and subsequent regression tests. It is not a measurement
of a released build or a full rerun on the final tree.

Each shard ran `cargo mutants --workspace --in-place --no-shuffle --shard k/8`
with its own build and output directories. All eight unmutated baselines
passed. The tool selected tests by affected package. Policy mutations
ran the policy package tests without the downstream host integration
suite. Wall times ranged from 47 to 55 minutes per concurrent shard.

| File | Selected | Caught | Missed | Timeout | Unviable |
|---|---:|---:|---:|---:|---:|
| policy/src/lib.rs | 314 | 246 | 53 | 0 | 15 |
| host/src/taint.rs | 127 | 127 | 0 | 0 | 0 |
| host/src/verifier.rs | 229 | 213 | 5 | 4 | 7 |
| Total | 670 | 586 | 58 | 4 | 22 |

The combined outcome names match the snapshot’s `cargo mutants --list`
exactly, including multiplicity. There were 733 candidates before
configured exclusions. All four timeouts occurred in
`strip_strings_and_comments` at lines 778–779. They are inconclusive.
Among the 644 mutations with completed test decisions, 586 were
caught (91.0%). This fraction measures sensitivity to these edits.

### Survivor breakdown and focused reruns

| Family | Original misses | Caught in focused reruns |
|---|---:|---:|
| HTTP capability query | 13 | 13 |
| Call-limit merge helpers and accessors | 16 | 16 |
| Strict flow flag merge and accessor | 3 | 3 |
| Landlock availability and startup check | 3 | 2 |
| Verifier lexical fallback and lambda detection | 5 | 5 |
| Subprocess classification, approvals, arguments and flag parsing | 10 | — |
| Sandbox prefix splitting and traversal budgets | 6 | — |
| Path resolution and dangling links | 2 | — |

After adding direct assertions to `gate_decisions` and `verifier`,
focused runs covered 51 distinct mutations, including 40 original
misses. They caught 50, including 39 original misses. A constant
`true` for Landlock availability matched this kernel. The other
18 original misses were outside the focused selection. Dashes mean
no follow-up measurement. Neither a survivor nor a timeout alone
establishes a vulnerability. The table keeps the full run separate
from the selected reruns.

## Honest limits

- **Mutation testing measures the *test suite*, not the code.** A
  zero-survivors result means "the tests are sensitive to single-
  line mutations of the security gates." It does NOT mean "the gates
  are correct" — a logic bug in the original code that's also in the
  test's expectation passes mutation testing trivially.
- **Slow even when scoped.** 30–90 minutes per run. Real-time
  feedback is impossible.
- **Equivalent mutants take operator time.** Budget 5–10 minutes
  per surviving mutant for triage on a clean run.
- **Doesn't compose with flaky tests.** A 1% flake rate gets
  amplified to a wall of false survivors when the test suite is
  rerun hundreds of times. If a mutant run shows weird variance, fix the
  flake first; the mutant signal is unusable until tests are
  deterministic.

## Where this fits in the security toolbox

Mutation testing is one of several empirical signals on top of the
threat model:

| Signal                                                | What it answers                                                |
|-------------------------------------------------------|----------------------------------------------------------------|
| [`cargo-fuzz` + stable randomized sweep](../fuzz/README.md) | "Does the parser / verifier panic on malformed input?"   |
| [Hand-written exfil probe](../examples/local_executor/run_exfil.py) | "Does the IFC layer block the attacks we already know about?" |
| [AI-driven pentest harness](../examples/local_executor/run_pentest.py) | "Does the IFC layer block attacks Sonnet/Opus invent?" |
| Mutation testing (this doc)                          | "Do the tests catch one-character regressions in the gates?"   |
| [Static bypass audit](security-audit.md)              | "Did a human review every code path with hostile intent?"     |

Each one catches a different class of mistake. Mutation testing's
specific contribution: it's the only mechanical signal on **test
quality**. Coverage tells you what ran. Pentests tell you what an
adversary couldn't bypass. Mutation testing tells you whether the
tests would *notice* if the gate broke.

## Running locally

```sh
# Install cargo-mutants once.
cargo install cargo-mutants --locked

# Run the full configured scope (the three security-critical files):
cargo mutants --jobs 4 --no-shuffle

# Run on a single file for quick iteration:
cargo mutants --jobs 4 --no-shuffle -f crates/policy/src/lib.rs

# List the mutants without running them — useful for estimating
# scope before kicking off a long run:
cargo mutants --list -f crates/host/src/taint.rs

# Re-run only previously-missing mutants (after adding tests):
cargo mutants --jobs 4 --in-place --iterate
```

Output lands in `mutants.out/` (or whatever `--output` says). Open
`mutants.out/missed.txt` for triage.

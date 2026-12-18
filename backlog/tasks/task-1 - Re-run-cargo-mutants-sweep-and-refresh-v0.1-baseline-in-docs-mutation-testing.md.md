---
id: TASK-1
title: Refresh mutation-testing.md's v0.1 baseline after re-running cargo-mutants
status: Done
assignee:
  - '@codex'
created_date: '2026-07-04 16:01'
updated_date: '2026-12-16 20:15'
labels:
  - mutation-testing
  - tech-debt
dependencies: []
ordinal: 1000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
crates/host/src/verifier.rs has grown substantially (the T6 AST-based taint-propagation pass), so the mutant counts and survivor breakdown in the 'Baseline as of v0.1' section are stale. Could not be run in the sandboxed dev environment (cargo-mutants unavailable).
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Full cargo-mutants sweep run against the current .cargo/mutants.toml scope
- [x] #2 docs/mutation-testing.md's Baseline section updated with fresh numbers
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Revalidate mutant exclusions after policy changes, run the configured mutation sweep on an isolated snapshot and record measured outcomes and shard sizing.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Running cargo-mutants 27.0.0 on eight isolated snapshot shards. Rechecked line exclusions and test comments. CI resized for 670 selected mutations, 12 shards and two jobs per shard.

Verified the multiset of all 670 reported outcomes against the final selection. The full snapshot run had 586 caught, 58 missed, 22 unviable and 4 timeouts. Distinct focused reruns caught 50 of 51 selected mutations, including 39 original misses. Final precommit gates passed and the Linux workspace passed 893 tests. Detailed per-file and per-family counts are in docs/mutation-testing.md.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Replaced the v0.1 baseline with measured results and a separate account of focused reruns. Repaired stale exclusions, resized the weekly matrix and added policy and verifier tests. The full sweep predates the final tests. Four timeouts and 19 original misses lack a subsequent caught result.
<!-- SECTION:FINAL_SUMMARY:END -->

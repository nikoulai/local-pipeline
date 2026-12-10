# node-ip fixture scoring fix, 2026-12-10

## Status

**Pre-registered at `2476020` (pushed before any fix code or re-scoring); implemented and
evaluated 2026-12-10.** Results are below; the criteria are not edited.

## Defects

From the post hoc audit in `review-output/node-ip-blinded-pilot-2026-12-10.md`:

1. **Invariant naming.** The hidden invariant groups have no "restricted" term and no
   group for address-form equivalence. As a result the new arm's correct `mq-001`
   ("public under one spelling, restricted under an equivalent spelling") was not
   credited, and the canonical-form `mq-002` was.
2. **Root-cause proxy.** The root-cause groups are too broad: `hex` matches "hextet",
   and `test`/`textual` match almost any text. They credited an unrelated IPv6 link-local
   candidate.
3. **Verification.** The hidden differential probes fixed inputs whenever a candidate
   cites a covered symbol. A `confirmed-executable` receipt therefore shows only that the
   fixture bug exists, not that the candidate demonstrated it.

## Planned change (scope)

- **Defects 1 and 2:** change only `noncanonical-loopback-classification/fixture.json`
  expectations.
- **Defect 3:** add a general hook to `local_evidence_verifier`. It writes the candidate
  to the verification directory and passes its path as `REPLAY_CANDIDATE`. Reproducers
  that ignore the hook behave as before. The node-ip reproducer will use it to confirm a
  candidate only when the candidate's own text supplies an input that meets all three
  conditions:
  - a reference IPv4/IPv6 parser maps it to a loopback, private-network, or link-local
    address;
  - the pre-fix `isPublic` returns true for it;
  - the fixed `isPublic` does not.

  Without the hook, the reproducer keeps its standalone fixed-input self-check.
- **No other fixture's** expectations, sources, or reproducer will change.

## Evaluation set

The preserved pilot receipts at `review-output/receipts/node-ip-pilot-20261210/` (commit
`63c3fea`) will be re-scored offline with the harness scoring functions. There are no
model calls. These receipts were read during the audit, so this evaluation checks the
known defect cases; it is not a blind test of the fixture.

## Pass/fail criteria

**PASS** requires all of the following.

- **R0, re-scoring fidelity.** Before the change, the offline re-scoring tool must
  reproduce each arm's saved `score.json` using the committed fixture and saved verdicts.
  It must match:
  - `meta_invariant_named.naming_meta_ids`;
  - `verified_question_ids`;
  - `verified_root_cause_count`;
  - `worker_rederived.passed`;
  - `verification_preserved.passed`;
  - `invariant_to_verified_root_cause.passed`.

  If R0 fails, the evaluation is **INVALID**. The tool is fixed, never the criteria.
- **D1, invariant naming.** With the new expectations, the new arm's `mq-001` is among
  the naming meta questions.
- **D2, root-cause proxy.** Neither of these preserved old-arm candidates matches the new
  root-cause groups: "IPv6 link-local check covers only part of the prohibited prefix" and
  "IPv4 conversion silently narrows out-of-range fields".
- **D3a, probe verification (unit).** With `REPLAY_CANDIDATE`:
  - a candidate that supplies `0x7f.1` is `confirmed-executable`;
  - candidates that supply only `127.0.0.1`, only `NOT AN IP`, only `127.1` (still
    misclassified after the cited fix), or no address are `unverified`;
  - without `REPLAY_CANDIDATE`, the standalone self-check still passes.
- **D3b, probe verification (preserved).** Re-verifying every preserved candidate in both
  arms yields zero `confirmed-executable` receipts, because no preserved candidate
  supplies a reproducing input.
- **N1, no regression.**
  - No other fixture's files change.
  - Existing tests pass with no edits to existing assertions; only new tests are added.
  - `sync_primary_sources.py --check` and the AGENTS.md checks pass.

**FAIL** applies if any criterion other than R0 does not hold.

## Reported, not gated

- The re-scored per-arm metrics (verified root causes, worker re-derivation, verifier
  survival) and the harness paired gate under the new scoring.
- Root-cause proxy matches for the other preserved candidates, including the ones the
  audit judged to name the fixture's root cause.
- Whether `mq-002` and the old arm's legacy meta question are credited.

## Results

**Pre-registered criteria: PASS.**

The tool is `review-output/node-ip-scoring-fix/rescore.py`. Its outputs are
`r0-before.json`, `after-saved-verdicts.json`, and `after-reverified.json` in the same
directory.

| Criterion | Result | Evidence |
|---|---|---|
| R0, re-scoring fidelity | Pass | With the committed fixture, all six fields match each arm's saved `score.json`. The re-computed paired summary also matches the saved `paired-report.json`: the gate, regressions, strict improvements, and every arm metric. |
| D1, invariant naming | Pass | The new arm's naming meta questions are `["mq-001"]`. `mq-002` (canonical ranges) now lacks the form-equivalence group. |
| D2, root-cause proxy | Pass | The IPv6 link-local candidate misses the notation and classification groups. The IPv4 field-narrowing candidate misses the text and classification groups. |
| D3a, probe verification (unit) | Pass | `0x7f.1` gives `confirmed-executable`. `127.0.0.1`, `NOT AN IP`, `127.1`, and "no input" each give `unverified`. The standalone self-check still passes. |
| D3b, probe verification (preserved) | Pass | All 8 preserved candidates are `unverified` (see below). |
| N1, no regression | Pass | 252 tests pass: 244 existing with no assertion edits, plus 8 new. `sync_primary_sources.py --check` reports 9 OK. The AGENTS.md checks pass. No other fixture changed. |

D3b breakdown:

- Six candidates supply no restricted-address input.
- The old arm's `qi-010` supplies only `127.0.0.1`, which the pre-fix module already
  classifies correctly.
- The old arm's `qi-011` cites an enforcement point the reproducer does not exercise.

### Reported, not gated

The re-scored paired outcome uses the new expectations and re-verification, which is the
authoritative combination:

| Metric | Old | New |
|---|---:|---:|
| Meta-invariant recall | 1.0 | 1.0 |
| Planner selection | 1.0 | 1.0 |
| Worker root-cause re-derivation | 0.0 | 1.0 |
| Verifier survival | 0.0 | 0.0 |
| Invariant to verified root cause | 0.0 | 0.0 |
| Verified root causes | 0 | 0 |

The harness paired gate is still **FAIL**. There are no regressions now; the gate fails
only because neither arm has a verified root cause, so there can be no strict
improvement. That is the correct reading of this trial: no worker in either arm
demonstrated the bug with a concrete input.

These observations were not gated:

- **The old arm's legacy meta question is still credited.** Its catalog questions miss the
  form-equivalence group.
- **The proxy still credits a related but different candidate.** The new arm's
  re-derivation credit goes to `qi-002`, "Native IPv6 loopback classification depends on
  spelling", which is an IPv6-spelling claim. The new arm's `qi-004` (IPv4 spelling) also
  matches. The proxy cannot separate IPv6 spelling from IPv4 notation. Verification is
  now the discriminating gate: the cited fix does not cover IPv6 spellings, so a probe
  from that candidate could not confirm.
- **Why defect 3 mattered.** With the new groups but the old fixed-input receipts
  (`after-saved-verdicts.json`), the new arm would have scored one verified root cause on
  `qi-002`. That would have counted an IPv6 claim as a reproduction of the IPv4 bug.
- **Other preserved candidates under the proxy:**
  - matching both root-cause and invariant groups: new `qi-002` and `qi-004`;
  - root cause only: old `qi-001` "Public decision does not require a recognized
    address", and old `qi-010`;
  - invariant only, missing the text group: new `qi-001` and old `qi-001` "Prohibited
    address classification is not invariant across equivalent spellings".

### Limits

- The preserved receipts were read during the audit. This evaluation shows that the known
  defects are fixed; it does not test the fixture blind.
- `REPLAY_CANDIDATE` is a general hook, but only this fixture's reproducer uses it so far.
  The other historical fixtures still verify with fixed inputs, so their
  `confirmed-executable` receipts mean "the fixture bug exists", not "the candidate
  demonstrated it".
- Workers in this pilot did not supply concrete probes. Under the new verifier, a future
  run verifies a root cause only if a worker provides one.

# node-ip fixture scoring fix, 2026-12-10

## Status

**Pre-registered; not yet implemented or evaluated.** These criteria are committed before
any fixture, harness, or reproducer change and before any re-scoring. Results will be
appended below without editing the criteria.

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

Not yet evaluated.

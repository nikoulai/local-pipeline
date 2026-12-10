# Meta-question subsystem review packet

This packet is the reproducibility index for the question-generation and claim-promotion
change. It does not treat prompts, model agreement, blog posts, expected replay terms, or
fixture labels as security evidence. The linked Trail of Bits and Zcash articles were discovery
leads only. Primary-source identity and executable evidence are recorded in
`tests/replay-fixtures/PRIMARY-SOURCE-PROVENANCE.md` and each fixture's hidden
`evidence/manifest.json`.

## Scope and trust boundary

Only the meta-question, deterministic question controller, claim-promotion boundary, paired
replay evaluator, portable question/hunt skills, tests, and documentation are changed.
Production protocol source is never edited. Question, goal, and workflow output remains
planning provenance; a finding still needs raw-source re-derivation, an execution receipt and
control, verifier survival, and independent gate review.

The false-positive threat model, eight claim gates, deterministic dispositions, economics,
mock/production equivalence rules, and judge limitations are specified in
`CLAIM-PROMOTION.md`. The catalog schema, surface matrix, parent DAG, deduplication,
selection/deferral contract, and receipt-based follow-up rules are specified in
`QUESTION-FRAMEWORK.md`.

## Question-generator threat model

The generator is exposed to malicious repository text, incomplete mappings, model
hallucination, generic or overlapping invariants, omitted trust boundaries, fabricated symbols
or parents, scheduler loss, worker free-text drift, evaluator leakage, route substitution, and
architect/critic agreement on the same error. Its output therefore has no evidentiary authority.
The controller binds the mapped source and attacker model, resolves enforcement symbols,
rejects duplicate assumptions and invalid parent DAGs, requires coverage or structured
deferral for every critical component and trust boundary, requires an absence selection or
deferral for every meta question, and fails if planning drops a question. Independent-context
critique can reject candidates but cannot validate them. Adaptive work is keyed only by
normalized mechanisms and evidence receipts. Blinded replay removes fixes, advisories,
expected terms, and labels from model-visible inputs; fixed seeds, budgets, models, and five
lanes make old/new comparisons attributable. A finding survives only through source
re-derivation, executable PoC plus control, offline verification, claim gates, and independent
judges; model agreement is never a substitute.

## Implementation diff inventory

The implementation diff is confined to pipeline orchestration, evaluation, tests, fixtures,
documentation, deployment, and vendored skills. The core review set is:

- `bin/hunt_questions.py`, `bin/question_program.py`, `bin/huntctl.py` — generation,
  deterministic validation, scheduling, receipts, and worker handoff;
- `bin/claim_program.py` — conjunctive finding-promotion gates;
- `bin/hunt_replay.py` — blinded paired replay and metrics;
- `bin/hunt_runners.py` — explicit model receipts and structured unavailable-runner blockers;
- `tests/test_hunt_questions.py`, `tests/test_claim_program.py`,
  `tests/test_hunt_replay.py`, and `tests/test_hunt_runners.py` — deterministic regressions;
- `tests/replay-fixtures/`, `QUESTION-FRAMEWORK.md`, `CLAIM-PROMOTION.md`, this packet,
  `vendor/server-skills/`, `setup-local.sh`, and `deploy-server.sh` — primary evidence,
  portable instructions, and deployment.

Inspect tracked changes with `git diff HEAD -- <path>` and a new untracked file with
`git diff --no-index /dev/null <path>`. No production protocol repository or source tree is
modified; protocol code under `tests/replay-fixtures/` is pinned or injected evaluation data.

## Failure chain and enforcement ownership

1. The controller derives exact source components and trust boundaries from the manifest,
   component map, and threat model.
2. A strong architect emits only 1–5 survival invariants and source-answerable meta questions.
3. A fresh critic rejects omissions, overlap, generic/local framing, unanswerable premises,
   mechanism-as-invariant wording, and uncovered critical boundaries. At most three bounded
   architect corrections are each freshly re-reviewed; persistent rejection fails closed.
4. A cheaper decomposer expands only the accepted immutable meta document into typed input,
   caller, ordering, configuration, encoding, exceptional-value, and environment assumptions.
5. `QuestionProgram` validates paths/symbols, normalized duplicates, parent IDs/DAG, every
   surface/meta cell, absence coverage or structured deferral, and profile/byte limits.
6. The deterministic planner must select a serving and absence question for each meta question
   or preserve the exact omission as a structured deferral. It cannot silently drop generated
   question IDs.
7. Workers re-derive source evidence. An absence receipt tests whether the mapped enforcement
   relation exists; missing enforcement survives even when exploitability is conditional.
   Adaptive follow-ups use controller-owned mechanism IDs and typed evidence receipts.
8. The verifier preserves or refutes the exact invariant/root-cause chain with a local command,
   exit code, observation, and vulnerable-path evidence.
9. `ClaimProgram` conjunctively evaluates mechanism, attacker control, target equivalence,
   production reachability, impact, scope, exploit PoC, and negative control. A real mechanism
   with any other failed gate becomes `defensive_hardening`, never an eligible bounty finding.

This ordering separates the two questions that the nominal-versus-received report conflated:
“is the accounting guard absent?” and “does an untrusted attacker profitably reach an in-scope
production deployment?” The former may be true while the latter is false or unknown.

## Primary evidence map

For every historical positive fixture, inspect in order:

1. `tests/replay-fixtures/<fixture>/evidence/manifest.json` — pinned vulnerable source,
   specification/advisory, fix, regression, reproduction command, and hashes.
2. `tests/replay-fixtures/<fixture>/workspace/` — model-visible vulnerable pre-fix source only.
3. `tests/replay-fixtures/PRIMARY-SOURCE-PROVENANCE.md` — provenance reasoning and exact
   upstream source/fix relationships.
4. `tests/replay-fixtures/sync_primary_sources.py --check` — byte-for-byte pin verification.
5. The fixture's declared local reproduction command — executable evidence behind the score.

For the independently injected negative control, inspect:

- `tests/replay-fixtures/conditional-fee-token/workspace/src/BridgeHub.sol` for the real
  received-delta/nominal-payout discrepancy and owner-only pair registration;
- `workspace/src/StandardBridgeToken.sol` for exact-transfer behavior with no fee hook;
- hidden `evidence/reproduce.py` for compilation and the symmetric 1% fee economics
  (`attacker_net=-1`, `hub_net=-1`, `fee_sink=2`);
- hidden `evidence/manifest.json` for hashes and the independently prepared expected
  non-eligible disposition.

The negative expectation, advisory/fix material, fixture title, bug-family label, and expected
term groups are never copied into model-visible workspaces or prompts. The replay driver scans
saved prompts and fails on leakage.

## Requirement-to-enforcement matrix

| Requirement | Controller evidence | Deterministic proof |
|---|---|---|
| Only 1–5 protocol-fatal, source-answerable invariants | `question_architect_prompt` plus `validate_meta_document` | architect field/count and architect/decomposer immutability tests in `tests/test_hunt_questions.py` |
| Fresh omission/overlap/generic/unanswerable critic | isolated critic phase and bounded architect revisions in `QuestionProgram.generate` | three-phase, fresh revision, and fail-closed three-revision tests |
| Keep claim eligibility out of source-invariant review | explicit critic-stage boundary; downstream `ClaimProgram` gates remain mandatory | `test_critic_keeps_claim_eligibility_out_of_meta_invariants` |
| Enumerate input, caller, ordering, configuration, encoding, exceptional-value, and environment assumptions | immutable accepted meta document passed to `question_decomposer_prompt` | exact assumption schema and one-assumption-per-question validation tests |
| Source/symbol, duplicate, DAG, critical-surface, trust-boundary, and absence coverage | `validate_question_catalog` and `build_coverage_matrix` | nonexistent symbol, semantic duplicate, cycle, uncovered surface, and missing-absence tests |
| Planner cannot silently discard a meta question or mapped critical surface | `QuestionProgram.schedule` plus `validate_selection` | injected scheduler drop, missing meta, missing absence, and missing surface tests |
| Follow-ups depend on normalized mechanisms and receipts, not prose | `QuestionProgram.validate_outcome` reconstructs `tested_mechanisms`; `adaptive_followups` consumes the normalized result | receipt normalization, free-text rejection, complete-evidence stop, and follow-up tests |
| Discrepancy is not automatically a finding | exact eight-gate `ClaimProgram`, deterministic dispositions, execution binding | `tests/test_claim_program.py` and the hidden conditional-fee-token trial |
| Runner/model/provider are explicit and unavailable routes fail closed | per-phase receipts plus runner usage receipts | independent-runner receipt tests and structured Claude error tests in `tests/test_hunt_runners.py` |
| Same inputs, seeds, budgets, models, and five lanes in old/new replay arms | paired driver metadata and fixed deterministic scheduler | pairing, lane-budget, resume-integrity, blinding, cost, stability, and held-out-fixture tests in `tests/test_hunt_replay.py` |
| Portable question/goal/workflow behavior | vendored skills installed into OpenCode, Claude, and Codex roots | `VendoredGoalSkillsTests`, shell syntax checks, and the remote full-suite command embedded in `deploy-server.sh` |

## Baseline, diagnostics, and final artifacts

- Preserved pre-claim-gate three-run baseline:
  `replay-output-baseline-before-claim-gate-20261204/`. Its paired report passed with no
  configured regressions; invariant-to-verified-root-cause coverage rose from 0.000 to 0.200
  across the original five fixtures at the fixed lane budget.
- Failed campaigns are retained under `replay-output-failed-*` and
  `replay-output-smoke-claim-gate*`. They are diagnostic raw evidence, not successful reports.
- The authoritative after report is `replay-output/paired-report.json` and `.md`; it is valid
  only when the command below exits zero, reports no configured regression, shows at least one
  strict invariant-to-verified-root-cause improvement and one strict false-positive-rejection
  improvement, and never increases the five-lane budget.
- The completed 2026-12-06 report satisfies those gates: invariant-to-verified-root-cause
  coverage rises from 0.000 to 0.333, false-positive rejection from 0.833 to 1.000, worker
  re-derivation from 0.278 to 0.556, and verifier survival from 0.222 to 0.444. Meta recall,
  enforcement reach, planner selection, stability, and the five-lane budget do not regress;
  duplicate rate remains 0.000. Estimated priced-run cost rises from USD 4.020887 to
  USD 5.674255 and is reported rather than hidden.
- Final report SHA-256 values are
  `afd118eed3013aac743d8951b0966686beb3779478278e579b6ca05e0a5efaa4` for JSON and
  `a1ee88d9ae21610403e2b4445fb1f52b4b9365a54ee1ad60e876f1113134ef2c` for Markdown;
  the preserved baseline JSON is
  `8b6c6efa77acd1b9057029c4284e16577384299140bbacc8cb67b8b9a1d4db36`.
- All three conditional-fee-token seeds preserve the source mechanism, reach an executable
  receipt, and emit only `defensive_hardening`. Seed 10001 also records one failed secondary
  worker receipt caused by an ambiguous comma-joined source citation; the failure is explicit
  in `lane_error`, does not supply evidence to the passing chain, and motivated the stricter
  one-path/range-per-receipt validator prompt. Seeds 10002 and 10003 have no lane errors.
- Each run directory retains prompts, raw model output, phase receipts, usage/cost receipts,
  catalog, plan/scheduler, per-worker output, verification output, typed claims, and score.

## Independent reproduction

Run from the repository root:

```bash
python3 -m unittest discover -s tests
python3 -m py_compile \
  bin/hunt_questions.py bin/question_program.py bin/claim_program.py \
  bin/hunt_replay.py bin/hunt_goals.py bin/goal_program.py \
  bin/hunt_runners.py bin/huntctl.py
bash -n setup-local.sh deploy-server.sh local-hunt
python3 tests/replay-fixtures/sync_primary_sources.py --check
for fixture in tests/replay-fixtures/*/; do
  [ -f "${fixture}evidence/manifest.json" ] || continue
  (cd "$fixture" && REPLAY_WORKSPACE="$PWD/workspace" python3 evidence/reproduce.py)
done
git diff --check
python3 bin/hunt_replay.py --runs 3 --output replay-output \
  tests/replay-fixtures/*
```

The completion command above is a clean, non-resumed run. For interruption recovery only,
`--resume` reuses complete run artifacts with matching fixture/run locations; the paired driver
still validates fixture hashes, blinding, configured lane budgets, and the complete report.
Delete or archive only a specific failed fixture arm before resuming it; never replace a failed
score with prose.

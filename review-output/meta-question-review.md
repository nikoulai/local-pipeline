# Meta-question subsystem review packet

Prepared 2026-12-04 from primary sources and raw local artifacts. Linked
harness-engineering and Zcash articles were treated only as discovery leads and are not
evidence for any claim below.

## Scope and reproducibility boundary

This change is limited to meta-question generation, deterministic validation, scheduling,
worker question receipts, and blinded replay evaluation. It does not modify production
protocol source, add audit lanes, broaden fixture source scope, expose hidden expectations
to prompts, or accept model agreement as verification. The paired harness assigns the same
fixed five-lane budget to each arm; a trial that fails before scheduling executes zero lanes.
For these fixtures, hidden advisory, fix, regression, expected-term, label, and reproduction
material is outside the declared fixture workspace and retained prompts. The harness does not
prove OS-level confinement of an external model runner, so that remains an explicit threat-model
assumption rather than part of the blinding claim.

Primary fixture provenance, commit IDs, URLs, and hashes are recorded in
`tests/replay-fixtures/PRIMARY-SOURCE-PROVENANCE.md`. The machine-checked evidence for each
case is under `tests/replay-fixtures/<fixture>/evidence/`; it is copied neither into the
workspace nor into model prompts.

## Raw evidence inventory

- Pre-edit three-run baseline: `replay-output/baseline-pre-edit-success-20261202/`.
  All 15 runs failed before catalog acceptance. Twelve failures were non-canonical
  worker-authored mechanism identifiers; two were false negatives for declaration-shaped
  symbols; one was an extra catalog field. No baseline run reached planning or verification.
- Successful controlled paired smoke before the final verifier binding:
  `replay-output/smoke-paired-claude-v9-20261202/`. This established that the new chain can
  reach and verify the Parse root cause at five lanes, but is diagnostic rather than the
  final report.
- Adversarial diagnostic runs: `replay-output/smoke-paired-claude-v10-20261202/` and
  `replay-output/smoke-paired-claude-v11-20261202/`. V10 exposed a worker incorrectly
  treating a documented admission premise as missing source. V11 is invalid because the
  provider returned HTTP 429 before the new arm; it is retained as a negative artifact.
- Completed serial hybrid diagnostic:
  `replay-output/smoke-paired-ollama-v15-20261203/`. Both arms used five lanes. The original
  report failed the strict-improvement gate. Rescoring its immutable catalog, plan, worker,
  and verifier artifacts with the corrected deterministic scorer selects the named
  independent absence question `qi-010` at `HooksRouter.handleDelete`; planning preserves
  it, but the worker does not re-derive the fixture's `handlePost` root cause and the hidden
  verifier correctly refuses to transfer `handlePost` reproduction credit to `handleDelete`.
  This run therefore remains a failed diagnostic, not final evaluation evidence.
- First exact Claude campaign after access restoration:
  `replay-output/failed-blinding-20261203-run1/`. Before stopping at the held-out
  fixture, `guarded-handlers-gap` completed all three repetitions with old 0/3 and new 1/3
  invariant-to-verified-root-cause chains at five lanes. The campaign then failed its
  blinding assertion because three fixture `adapter_context` values named their hidden fix
  commits. Those values were removed, and fixture validation now rejects model-visible
  title, origin, bug-family label, advisory URL, fix commit, or scoring-expectation fields
  before any model call.
- Corrected exact-command attempt:
  `replay-output/failed-claude-limit-20261203-run2/`. All 30 model calls returned zero-token
  HTTP 429 `usage_limit_reached` receipts. Claude reported that the five-hour limit resets
  at 18:10 Europe/Athens on 2026-12-03. The paired report therefore exited 1 and is provider-
  invalid evidence, not a comparison of the implementations.
- Representative pre-change production ledgers and raw model JSON:
  `/Users/nikos/.local/share/web3-hunter/runs/20261122T173104Z-chia-blockchain-*/`,
  `/Users/nikos/.local/share/web3-hunter/runs/20261122T204256Z-starkgate-cairo-*/`, and
  `/Users/nikos/.local/share/web3-hunter/runs/20261123T205124Z-starkgate-solidity-*/`.
  The inspected population contained 45 raw runs and 47 QUESTION_LOG ledgers.
- First complete Ollama paired campaign before the final scheduler/scorer corrections:
  `replay-output/failed-ollama-paired-20261204-run4/`. It produced one strict chain
  improvement but failed because a first-match scorer ignored later complete same-question
  paths, the scheduler spent lanes on overlapping enforcement symbols, and early architect
  failures were compared as executed-lane counts rather than equal fixed budgets. The raw
  artifacts were preserved unchanged and drove general fixes rather than fixture answers.
- Final passing paired artifacts: `replay-output/`. A host tool-runtime update interrupted
  the last fixture after 27/30 trials. Resume validation reused only trials whose fixture,
  arm, and seed metadata matched; it archived the partial trial under
  `replay-output/new/unrendered-signature-fields/interrupted/run-01/`, reran the three
  incomplete trials, rechecked prompt blinding for every trial, and produced the final
  `paired-report.json` and `paired-report.md` with exit status zero.

## Reconstructed failure chain

1. Source mapping identified critical components and trust boundaries, but the one-pass
   generator was asked to invent meta invariants, decompose them, and satisfy a large schema
   in one context.
2. The prompt emphasized a fixed question count rather than the smallest set of protocol
   survival properties. Generated questions therefore mixed local defects, overlapping
   assumptions, and source-unanswerable helper behavior.
3. Assumption decomposition used free-form mechanism labels. The validator demanded a
   canonical representation but rejected harmless spelling variants instead of normalizing
   them. This caused 12/15 baseline runs to die before planning.
4. Declaration-shaped source references such as `struct frame_header` were treated as
   literal symbols, producing false absence results in two more baseline runs.
5. The model planner could select duplicates, omit a generated meta question, or fail to
   select an absence question without a complete mechanical accounting of what was dropped.
6. Worker output did not carry a reliably enforced meta-question/assumption/evidence chain.
   Adaptive follow-ups could be influenced by worker prose rather than normalized mechanisms
   and source receipts.
7. Verification therefore often had no traceable architect-to-question-to-worker chain. In
   replay, a fixture-wide PoC could also be executed for a candidate at a different symbol;
   the final harness binds every reproduction to explicit hidden enforcement points.

The replacement design separates the failure domains: strong architect, fresh independent
critic, bounded architect revision, cheap decomposer, deterministic validator and scheduler,
source-receipted worker, and execution-owning verifier.

## Survival invariants and flow relations

### Parse Server read-only master key

- Authority flow: documented read-only master credential -> admitted master-level request ->
  hook/job handler -> registry or job-state mutation.
- Conservation relation: `readonly(caller) => post_state = pre_state` for hook registrations,
  hook deletion/update, job status, and job execution side effects.
- Enforcement point: a full-write-authority rejection must occur after admission and before
  each mapped mutation sink. The caller's documented admission is a premise; absence of the
  upstream middleware body does not make the local call-site question unanswerable.

### Elysia rotated cookie secrets

- Validity flow: signed cookie payload + ordered configured secrets -> per-secret verification
  results -> aggregate decoded decision.
- Equivalence relation:
  `accept(payload, S) <=> exists s in S: Verify_s(payload) = true`.
- Conservation relation: the accumulator identity for logical OR is false. Initializing it to
  true makes the empty/no-match path accept, violating the equivalence.

### halo2 variable-base scalar multiplication

- Value/agreement flow: claimed base point -> assigned loop base cells -> repeated incomplete
  addition constraints -> output point.
- Agreement relation: for every loop step `i`, `loop_base_i = claimed_base`; equivalently,
  every copied `(x_p, y_p)` must be equality-constrained to the caller's base.
- A recurrence that is internally consistent but anchored to an attacker-chosen constant
  proves a different statement than the protocol intends.

### Bitcoin duplicate-input consensus

- State/value flow: block transaction inputs -> duplicate-input admission check -> UTXO spends
  and value accounting.
- Conservation relation: `|vin| = |unique(prevout)|` and every UTXO is consumed at most once
  within a transaction/block validation context.
- Agreement relation: transaction admission and block admission must enforce the same duplicate
  rule. Passing `false` for the duplicate check in `CheckBlock` violated that agreement.

### Zebra sighash consensus agreement

- Agreement flow: raw sighash byte -> Zebra interpretation -> digest/verification result,
  compared with zcashd consensus behavior.
- Equivalence relation: `accept_Zebra(tx) = accept_zcashd(tx)` for every raw hash-type byte.
- V5 must reject bytes outside its allowlist; V4 must retain the raw-byte commitment required
  by consensus rather than silently canonicalizing unsupported bits before hashing.

## Assumptions and real enforcement points

| Class | Assumption tested | Enforcement / evidence point |
| --- | --- | --- |
| Inputs | Restricted credentials, no-match secret lists, duplicate prevouts, arbitrary circuit witnesses, and malformed raw sighash bytes are attacker-controlled within the stated model. | Fixture threat model plus mapped handler/parser/constraint source; negative controls in each local reproducer. |
| Callers | Documented restricted roles and admission contracts are premises; callers may not gain capabilities omitted by the threat model. | Architect and worker prompts; attacker capabilities/non-capabilities; source-local downstream guard inspection. |
| Ordering | Authorization precedes mutation; aggregate verification starts at the OR identity; equality anchors precede recurrence use; consensus checks precede state transition. | `HooksRouter`/`FunctionsRouter`, Elysia `parseCookie`, halo2 `double_and_add`, Bitcoin `CheckBlock`/`CheckTransaction`. |
| Configuration | Secret rotation, role configuration, and consensus feature/version selection retain documented semantics at boundary values. | Official specifications plus pinned source and fix diff; configuration is not guessed when absent. |
| Encoding | Raw bytes that consensus distinguishes may not collapse to one internal value unless the specification permits it. | Zebra raw hash-type handling and upstream regression tests. |
| Exceptional values | Empty/no-match lists, duplicate entries, malformed flag bits, constant alternate witnesses, and delete/update variants are explicit test cases. | Executable differential/compiled PoCs under each fixture's hidden evidence directory. |
| Environment | Replay requires pinned files, local Node/Python/Rust/Clang tools, authenticated equal model routing, and a model-visible workspace containing no hidden evidence. | SHA-256 sync check, fixture validator, opaque model work directories, prompt-blinding scan, usage receipts. |

Every assumption is given a stable ID and normalized mechanism ID. Parent IDs must exist and
form a DAG. Duplicate normalized assumption statements are rejected. Every critical
surface/meta cell and every meta absence question is either selected or represented by a
structured deferral naming the exact question IDs and next action. After mandatory
meta/surface coverage, remaining fixed-budget slots are assigned round-robin to distinct
enforcement symbols within each meta invariant, then to globally distinct symbols, before
ordinary priority fill. This preserved `double_and_add` for both halo2 invariants in all
three final runs without adding questions or lanes.

## Static, historical, mutation, and executable checks

- `rg` located mapped symbols and raw prompt/ledger records.
- `git log`, `git diff`, and `git blame` were run on the vulnerable parent and exact security
  fix for all five primary cases. The commit pairs are in the provenance file.
- Narrow Semgrep checks (`--metrics=off`) resolved:
  `HooksRouter.handlePost`, Elysia's `let decoded = true`, halo2 `create_gate`, Bitcoin's
  duplicate-set insertion, and Zebra `hash_type.signed_outputs()`.
- Deterministic generated-domain property tests cover mechanism-ID normalization idempotence,
  symbol resolution, typed event IDs, DAGs, coverage, and repeatable scheduling.
- Fault injection removes a scheduled question and proves the selection validator rejects it.
  A forced malformed worker result proves one bounded correction and non-cascading lane
  isolation. A hidden-verifier test proves a Hooks reproducer cannot confirm a FunctionsRouter
  candidate.
- Source integrity and reproductions:

```sh
python3 tests/replay-fixtures/sync_primary_sources.py --check
for reproducer in tests/replay-fixtures/*/evidence/reproduce.py; do
  python3 "$reproducer"
done
```

The final deterministic result and exact reproducer output are recorded in the completion
section below. All seven pinned vulnerable-source files passed their SHA-256 checks, and all
five local reproducers emitted their expected `VULNERABLE:` result with exit status zero.

## Test and paired-evaluation commands

```sh
python3 -m unittest discover -v tests
python3 tests/replay-fixtures/sync_primary_sources.py --check
python3 bin/hunt_replay.py --runs 3 --output replay-output tests/replay-fixtures/*
git diff --check
```

The final paired report exits zero, shows identical lane budgets `[5]`, no per-fixture core
metric regression under its configured gates, and three strict improvements in
invariant-to-verified-root-cause coverage.
Raw prompts, raw model JSONL, normalized catalogs, plans, worker results, usage receipts,
verification logs, scores, and the paired JSON/Markdown report are retained below the output
root.

Final local check output (2026-12-04):

```text
Ran 88 tests in 0.094s
OK
7/7 pinned vulnerable-source SHA-256 checks: OK
Prompt blinding recheck: 30/30 trials OK
Fixture workspace file-set check: 5/5 exactly equal manifest.scope.include
Paired model routes: architect=ollama-cloud/kimi-k3:cloud in both arms;
worker=ollama-cloud/deepseek-v4.1-flash:cloud in both arms
VULNERABLE: read-only request reached createHook
VULNERABLE: no secret matched, but decoded remained true
VULNERABLE: block path accepted duplicate inputs while transaction check rejected them
VULNERABLE: constant loop base accepted without equality to claimed base
VULNERABLE: malformed 0x84 and valid 0x81 canonicalized to the same hash type
git diff --check: exit 0
```

The final output contains 30 terminal trial score/error artifacts, 674 retained prompt files
(including isolated attempts/corrections), and 2,716 raw or derived files below `old/` and
`new/`. Integrity identifiers:

```text
8b6c6efa77acd1b9057029c4284e16577384299140bbacc8cb67b8b9a1d4db36  replay-output/paired-report.json
98097579b1c5713cc9f0113e41677281aeca44591603773bc8ace7d11d247711  replay-output/paired-report.md
cffffb6de9ce17c19b63fb5e6298a5bf33e2e8204afa4331447c5bd5a5f4ae8f  tests/replay-fixtures/PRIMARY-SOURCE-PROVENANCE.md
b837dfdb2c6023a1a2f5f50ecd7a891b5a04afed93ddc1df64ef0b95d2d1de2b  review-output/meta-question-implementation.diff
```

If a long campaign is interrupted, rerun the same command with `--resume` (or
`HUNT_REPLAY_RESUME=1`). Completed trials are reused only after fixture, arm, and seed
metadata match; incomplete trial directories are moved under `interrupted/` before a clean
rerun. Resume behavior is deterministic-test covered and does not change scoring or lane
budgets, but its terminal-artifact check is not a cryptographic campaign receipt: it does not
bind the harness revision, runner/model configuration, fixture evidence, or reproducer digest.
Use a fresh output directory whenever any of those inputs change.

## Implementation diff boundary

The reviewable worktree diff is limited to the following subsystem files and fixtures:

- `bin/hunt_questions.py`: architect/critic/decomposer prompts, normalized mechanism IDs,
  source/symbol, duplicate, DAG, coverage, deferral, and history-provenance validation.
- `bin/question_program.py`: typed phase interface, bounded corrections, deterministic
  scheduling, per-invariant enforcement-symbol diversity, outcome receipts, and follow-ups.
- `bin/huntctl.py`: exact production phase routing and worker invariant-preservation prompt.
- `bin/hunt_replay.py`: fixture blinding, old/new paired execution, fixed-budget accounting,
  same-question scoring, verifier binding, cost/stability reporting, and metadata-checked resume.
- `tests/test_hunt_questions.py`, `tests/test_hunt_replay.py`, and
  `tests/replay-fixtures/`: deterministic tests and pinned primary-source fixtures.

Review the implementation patch with:

```sh
git diff -- bin/hunt_questions.py bin/question_program.py bin/huntctl.py bin/hunt_replay.py \
  tests/test_hunt_questions.py tests/test_hunt_replay.py tests/replay-fixtures
```

The same core code/test diff is preserved as
`review-output/meta-question-implementation.diff`; fixture bytes and primary evidence remain
separate so the patch cannot be mistaken for model-visible input.

## Threat model summary

Assets are benchmark blindness, invariant/critical-surface coverage, source provenance,
scope confinement, scheduling integrity, worker evidence integrity, and correlated executable
fixture verification. Trust boundaries are fixture loading, prompt assembly, model output,
deterministic validation, scheduling, worker evidence ingestion, and the hidden verifier.

Residual risks are documented in the standalone managed `threatmodel.md`: OS-level confinement
of the external model CLI is assumed rather than proven; resume artifacts lack a complete
campaign-provenance digest; architect and critic are fresh contexts but may share a provider
failure domain; the old arm cannot earn the new absence-kind credit; the fixed reproducer proves
fixture behavior correlated by path/terms rather than every word of a candidate's causal claim;
coverage is relative to declared scope; and source-level reproducibility depends on the named
local toolchains.

## Baseline versus after

Pre-edit production replay: 0/15 baseline runs reached a valid catalog, planning, workers, or
verification. That baseline is preserved at
`replay-output/baseline-pre-edit-success-20261202/` and is not mixed with the paired result.

Final harness-level blinded paired evaluation (five fixtures × three seeds × two arms):

| Metric | Old | New |
| --- | ---: | ---: |
| Meta-invariant recall | 0.867 | 0.867 |
| Enforcement-point reach | 0.867 | 0.867 |
| Absence-question reach | 0.000 | 0.867 |
| Planner selection | 0.867 | 0.867 |
| Worker root-cause re-derivation | 0.267 | 0.467 |
| Verifier survival | 0.200 | 0.333 |
| Invariant-to-verified-root-cause | 0.000 | 0.200 |
| Duplicate rate | 0.000 | 0.000 |
| Descriptive repeated-cell stability | 0.771 | 0.714 |
| Total tokens | 3,558,700 | 3,494,901 |

The stability number reports whether each fixture/metric cell had identical Boolean values
across all three seeds; it is descriptive and can fall when an arm changes from stable failure
to intermittent success. It is not treated as evidence that stable failure is preferable.

Strict configured-chain improvements occurred on `guarded-handlers-gap`,
`rotated-secret-init`, and `unconstrained-witness` (each old 0/3, new 1/3). No fixture-level
core metric regressed under the evaluator's configured gates, duplicate rate remained zero,
both arms retained a fixed budget of five lanes, and neither arm executed more than five lanes.
The old arm reproduces legacy schema behavior and cannot earn absence-kind credit, so this is a
capability comparison rather than a feature-neutral model-quality benchmark. The independently held-out
`unchecked-segment-length` fixture remained equal: each arm had one executable five-lane run
and two fail-closed architect runs.

The machine-readable authority is `replay-output/paired-report.json`; the rendered report is
`replay-output/paired-report.md`. The required command exited zero and printed `Result: PASS`,
`Strict improvements: guarded-handlers-gap, rotated-secret-init, unconstrained-witness`, and
`Regressions under configured gates: none`. PASS does not assert held-out success or improved
descriptive stability; the held-out chain remained 0.0 in both arms and stability decreased.

# Project-adaptive security question framework

## Change introduction

This upgrade makes question quality a measurable execution contract rather than a persuasive
prompt. It separates survival-invariant discovery from mechanical decomposition, adds an
independent semantic critic, requires deterministic meta/surface coverage, and replaces
worker-controlled follow-up budgets with evidence receipts. Replay can now attribute failure
to architecture, planning, worker re-derivation, or verification preservation.

The catalog contract moves from schema version 1 to **version 2**. Old catalogs and checkpoints
are not silently accepted: regenerate them before continuation. Planner deferrals and worker
results also use the new structured fields described below.

## Objective

Turn a project's security promises, trust boundaries, implementation technology, and
public vulnerability history into bounded questions that isolated auditing models can
answer with source evidence and local tests. Questions guide search; they never count as
findings. The existing generator, verifier, and independent judges remain the evidence
gate.

## Interview decisions

- General core with initial depth in Web3/smart contracts, cryptography and ZK circuits,
  and backend systems.
- Autonomous question selection, dispatch, and follow-up.
- Human-readable and machine-readable question logs retained for later phases and reuse.
- Reuse the pipeline's configured runner, model, and provider for question generation.
- Use public CVEs, advisories, and historical fixes in a provenance-separated track.
- Use balanced and deep profiles with hard question/follow-up limits; balanced mode stops
  follow-ups when a lane has broad falsification evidence and no remaining lead or gap.

## Flow

```text
official scope + pinned source
          |
          +--> bounded primary-source history intake
          |
discovery threat model + component map + specifications
          |
          v
technology classification
          |
          v
question blueprint (deterministic, no model): source fingerprint -> expert domains
    -> typed obligations (expert routes, tier, outcome, absence probe, history links)
          |
          v
meta architect: survival invariants + protocol-breaking meta questions only
    + one blueprint disposition per obligation (covered / not_applicable / tier-2 deferred)
          |
          v
fresh independent semantic critic (omissions, overlap, generic/unanswerable questions)
          |
          +--> at most six bounded architect corrections, each freshly re-reviewed
          |
          v
question decomposer: typed assumptions + bounded catalog questions
          |
          +--> independent source/spec questions (incl. missing-enforcement absence hunts)
          +--> history-informed variant/fix-bypass questions
          |
          v
schema v2 + source symbols + parent graph + surface/meta coverage matrix
          |
          v
lane planner selects question IDs under the same hard coverage matrix
          |
          v
isolated audit workers --> evidence receipts --> adaptive follow-ups --> Daybreak lanes
          |
          v
lead integration --> generator reproduction --> verifier --> two judges
```

## Question contract

Generation has three isolated model seams, configured independently:

- **Meta architect** (`HUNT_QUESTION_ARCHITECT_*`, default DeepSeek Pro): emits only 1–5
  survival invariants and protocol-breaking meta questions (`mq-*`). Each has exact
  `source_basis` points. It does not decompose questions or schedule lanes.
- **Question decomposer** (`HUNT_QUESTION_DECOMPOSER_*`, default GLM Flash): expands the
  immutable meta document into schema-version-2 assumptions and catalog questions.
  Changing any architect-owned field is rejected.
- **Independent critic** (`HUNT_QUESTION_CRITIC_*`, default a fresh DeepSeek Pro session):
  rejects generic questions, local-not-survival questions, semantic duplicates,
  unanswerable questions, mechanism-as-invariant text, omitted survival invariants, and
  uncovered critical surfaces. An omitted invariant must name an `attacker_path` (input
  the accepted threat model lets an attacker control, through the mapped entry to its sink)
  and exactly one written `outcome` (`value_creation`, `unauthorized_transfer`,
  `control_seizure`, `invalid_state_acceptance`, `state_disagreement`,
  `availability_or_execution_failure`). A property the documented security contract does
  not protect is a correctness property, not an omission, even when source can answer it;
  the controller rejects an omission without both fields or with another outcome.
  `pass` requires empty issue and omission lists. A rejected
  architect document receives at most six bounded source-grounded corrections, each in a
  fresh architect call followed by a fresh critic call; persistent rejection fails closed.

`question_program.py::QuestionProgram` owns this phase sequence plus selection coverage
and outcome accounting. The controller still owns provider credentials and execution.

Every schema-v2 catalog declares:

- a canonical `surface_map` (`surface-*`) derived deterministically from every included
  source file plus exact `path:symbol` references in `COMPONENTS.md` and
  `THREAT_MODEL.md`; all scope files remain searchable, while exact threat-model references
  are the critical coverage obligations that must be covered or explicitly deferred. Numeric
  `path:line-range` locators promote the containing path rather than masquerading as symbols;
- typed assumptions (`as-*`) with one meta reference, a specific statement, and a canonical
  mechanism ID; semantic duplicate statements and unused assumptions are rejected. A single
  unique assumption may be referenced by multiple distinct questions when separate mapped
  surfaces or absence/bypass/history tests are required;
- questions with exactly one `assumption_id` and `surface_id`, provenance track, technology,
  kind, falsifiable break attempt, attacker path, source-backed enforcement points,
  evidence requirements, safe falsification, priority, and optional cited history;
- a real, acyclic `parent_id` graph when parent links are used.

Question kinds remain `absence` (independent missing-enforcement hunt), `bypass` (visible
enforcement), and `variant` (history-informed only). At least half of every catalog is
independent. Every meta question needs at least one serving question and one absence question.
An absence question asks whether the required mapped enforcement or source-proven equivalent
exists. A missing mechanism survives even when attacker control, production reachability,
scope, impact, profitability, or executable reproduction is unresolved; those independent
facts are evaluated later by `ClaimProgram` and cannot be used to erase the source discrepancy.

The deterministic matrix is:

```text
critical component/trust boundary × applicable meta question
    × exactly one typed assumption × exact enforcement point
```

Every critical surface/meta cell must have a serving question or a structured deferral.
Deferrals contain `dq-*` ID, question IDs, meta IDs, affected surface IDs, a concrete
budget/applicability reason, and a next action. Unknown, duplicated, or mismatched IDs fail.
The planner applies the same matrix to selected questions. For each meta question it must
select both a serving and an absence question, or explicitly defer every missing required
question. Every unselected generated question must also appear by ID in a structured deferral;
an empty-ID cell deferral cannot hide generated work. Selecting an unrelated catalog entry no
longer makes an incomplete plan valid.

The validator also rejects paths outside mapped scope, nonexistent files/symbols (comments and
string literals do not count), malformed attacker models, normalized duplicate
IDs/questions/assumptions, invalid parent graphs, uncited history, and catalogs outside profile
or byte limits. Role order is preserved during duplicate detection; paraphrase-level semantic
deduplication belongs to the independent critic rather than a bag-of-words heuristic.

## Question blueprint (per-hunt metaframework)

`bin/question_blueprint.py` decides, per hunt and before any model call, which expert routes
the question program must account for. Without it, the architect alone chose the relevant
perspectives, and an omitted domain was caught only if the critic happened to notice.

1. `fingerprint_target` scans the mapped source with comments and string literals blanked.
   Each of 15 expert domains has identifier-level signals, so `assign_advice`, `ecrecover`,
   `convertToShares`, `CheckTransaction`, and `req.params` each count only within that
   domain's own file suffixes. Hits are recorded as `path:line`. Threat-model and
   component-map prose is a weaker documentary signal and never selects a domain alone.
2. `compile_blueprint` keeps domains that meet their signal threshold, fire at least one
   domain-defining anchor signal, and have at least one invariant family whose source
   precondition is present. Domains are ranked by how many scoped files carry their signals. Balanced keeps up to 3 such
   domains and deep up to 8; the cross-cutting `core` domain always applies. It then emits
   typed `ob-*` obligations, capped at 8 for balanced and 24 for deep. Each obligation
   records:
   - its tier and outcome class (value creation, unauthorized transfer, control seizure,
     invalid-state acceptance, or state disagreement);
   - the survival property it protects;
   - the questions a domain expert always asks, plus the missing-enforcement probe;
   - signal evidence and linked history items.

   Excluded domains, families with no precondition in source, and budget overflow are all
   recorded. When no specialized domain applies, the `core` survival routes become tier 1.
3. The architect sees only the fingerprinted lenses and must return `blueprint_coverage`
   with exactly one disposition per obligation:
   - `covered` names the covering meta questions;
   - `not_applicable` needs 1–4 resolving `path`/`symbol` points, including a file where
     the family signal fired;
   - `deferred` is allowed for tier 2 only.

   One survival invariant normally covers several routes. The blueprint is a floor, not a
   ceiling.
4. The critic may raise `blueprint_gap`. That code maps to a deterministic revision
   directive inside the same bounded revision loop.
5. The decomposer receives the expert questions as seeds and must return `obligation_links`
   that bind every covered tier-1 obligation to at least one catalog question serving a
   covering meta question.

`blueprint_coverage` and `obligation_links` are split off before validation, so the meta
document and the schema-v2 catalog keep their exact fields and existing checkpoints remain
valid. `HUNT_QUESTION_BLUEPRINT=0` restores the unconstrained architect.
`python3 bin/question_blueprint.py --repo <checkout> --include <paths...>` previews a scope.
To add an ecosystem, add one `ExpertDomain` to `EXPERT_DOMAINS`. Its lens must already
exist in `TECHNOLOGY_LENSES`, and the registry is checked at import time.

## Technology lenses

The initial registry covers:

- protocol invariants (cross-cutting, applied first): the survival-level invariant
  and the simple independent check that would fail loudly if the complex machinery
  lied; security-critical values or transitions whose enforcing check may be absent
  rather than wrong; implicit assumptions about callers, environment, ordering,
  configuration, and exceptional values with no enforcement point;
- ZK circuits: witness/advice binding, assignment versus verifier constraints,
  cross-row/region equality, exceptional points, range/canonicality, and spec mapping;
- cryptographic protocols: transcript/domain/key binding, encodings, algebraic exceptions,
  nonce handling, malleability, and known-good comparisons;
- smart contracts: authority/value flow, accounting conservation, callbacks, upgrades,
  oracle units/freshness, replay, and state ordering;
- backend services: authentication/authorization separation, unsafe fallback, partial
  configuration, tenant-aware caching, parsing, deserialization, and sensitive sinks;
- native parsers, distributed consensus, wallet/signing, and a source-grounded generic
  entrypoint-to-sink lens.

Additional ecosystems can be added to `TECHNOLOGY_LENSES` in
`bin/hunt_questions.py` without changing evidence gates or worker orchestration.

## Profiles and stop rules

| Profile | Meta invariants | Catalog | Selected lane cap | Follow-ups |
|---|---:|---:|---:|---|
| balanced | 1–5 | 8–16 questions | 20 | Up to two; stop only when every selected question has a valid falsification receipt |
| deep | 1–20 | 16–40 questions | 64 | Always run both bounded follow-ups |

The planner may select one question into more than one materially different lane, or
combine closely related questions in one lane. It must preserve question IDs. Useful
unselected questions remain visible as structured deferrals.

Every worker pass emits exactly one `question_receipts` entry per dispatched question:
catalog question ID, assumption ID, exact source locations, whether falsification was
performed, its observed result, `falsified|surviving|blocked` outcome, and blocking evidence.
Falsified and surviving receipts must examine every enforcement point. Blocking and candidate
evidence must contain an in-scope `path:line-or-range` plus a textual observation; a bare path
or locator is insufficient. Active candidates and surviving receipts must match by question ID.
Mechanism IDs come from the catalog assumption, not worker naming; free-text
`tested_mechanisms` and `coverage_gaps` never control the budget. Balanced follow-ups continue
only for missing, blocked, or surviving receipts. Checkpoint results are revalidated against
the restored catalog before reuse; an initial pass cannot be skipped, and recorded model calls
must agree with every skip marker.

## Claim survival

A surviving question proves only that a source-level assumption still deserves promotion
analysis. `bin/claim_program.py::ClaimProgram` deterministically validates the next boundary.
Each terminal lead has exactly one typed claim in `audit-output/CLAIMS.json`, and each claim
declares the complete conjunction of prerequisite question IDs. A falsified receipt in any
pass dominates; an eligible claim requires every prerequisite to survive.

The mandatory gates are `mechanism`, `attacker_control`, `target_equivalence`,
`production_reachability`, `impact`, `scope`, `exploit_poc`, and `negative_control`.
Their statuses derive the disposition mechanically:

- failed mechanism → `rejected`;
- unknown mechanism → `insufficient_evidence`;
- confirmed mechanism plus any other failed gate → `defensive_hardening`;
- no failures plus any unknown gate → `needs_live`;
- all gates pass → `eligible_finding`.

For theft, the impact gate can pass only when structured economics show
`attacker_asset_delta - attacker_cost > 0`, `victim_asset_delta < 0`, and attacker
beneficiary control. A security-relevant
harness substitution absent from production forces target-equivalence failure. Eligible
claims must name distinct exploit and negative-control tests; the offline verifier binds
those exact test names. Source-audit runs stay unrated, and neither worker nor judge agreement
can override these controller checks.

## Artifacts

- `artifacts/question-history.json`: structured public-history intake;
- `artifacts/question-catalog.json`: accepted schema-v2 catalog for automation;
- `artifacts/question-framework/fingerprint.json`, `blueprint.json`, and
  `blueprint-coverage.json`: deterministic signal hits, compiled obligations, and their
  architect dispositions plus decomposer links;
- `audit-output/QUESTION_BLUEPRINT.md`: human-readable blueprint and dispositions;
- `artifacts/question-framework/meta.json`: immutable architect output;
- `artifacts/question-framework/critique.json`: independent semantic verdict;
- `artifacts/question-framework/coverage-matrix.json`: deterministic catalog coverage;
- `artifacts/question-framework/{architect,architect_revision*,critic,critic_final*,decomposer}/`:
  prompt, raw output, usage, and an explicit role/runner/provider/model phase receipt;
- `artifacts/question-framework/question-log.jsonl`: full execution ledger;
- `audit-output/QUESTION_HISTORY.md`: human-readable, explicitly untrusted history;
- `audit-output/QUESTIONS.md`: reusable question catalog;
- `audit-output/QUESTION_LOG.md` and `QUESTION_LOG.jsonl`: selection, dispatch,
  follow-up, completion, and skip records.
- `audit-output/CLAIMS.json`: typed claim gates, dependency conjunctions, economics,
  target-equivalence record, PoC/control names, fix assessment, and disposition;
- `artifacts/claim-validation.json`: controller recomputation summary.

The integration worker and main generator read the question artifacts as planning
provenance. The controller hashes them before generation so later workers cannot silently
rewrite the search history.

## Replay evaluation

`bin/hunt_replay.py` is a repeatable evaluation mode kept separate from production audit
output. Each fixture under `tests/replay-fixtures/<name>/` pins a pre-fix source slice and
hidden expectations for the broken survival invariant, vulnerable enforcement point, root
cause, bug family, and preferred question kind. A held-out injected negative control separately
tests claim precision. The fix, advisory, labels, expected terms, and expected claim disposition
are never given to the architect, decomposer, critic, planner, worker, or claim critic.

The driver materializes a fresh workspace and runs the real three-role `QuestionProgram`
through a phase-aware runner: `(phase, prompt, work_dir)`. It saves architect, critic,
bounded reconciliation, and decomposer artifacts separately, then deterministically scores:

- **meta invariant named** — a protocol-breaking meta question names the broken survival invariant;
- **enforcement point reached** — a catalog question maps the vulnerable path/symbol;
- **absence serves and reaches** — the reaching question is absence-kind and serves the naming meta;
- **root-cause proxy** — root-cause terms occur in question/assumption text (explicitly a proxy);
- **track and cost** — track contribution, question counts, catalog bytes, reproduction rate,
  and per-fixture stability.

Live catalog-only usage (writes only under the chosen output root; exit 1 when unstable):

```sh
python3 bin/hunt_replay.py --runs 3 --output replay-output tests/replay-fixtures/*
```

To measure the question blueprint in isolation, compare the unconstrained three-role program
with the blueprint-constrained one. The report keeps `old`/`new` keys for baseline/candidate
and records the actual arms in `arm_implementations`:

```sh
python3 bin/hunt_replay.py --baseline new --candidate blueprint --runs 3 tests/replay-fixtures/*
```

`run_replay(..., full_lane=True, verification_runner=...)` extends the same run through the
production planner prompt/validator and initial worker prompt/receipt validator. It adds five
stage gates:

1. **architect generated** — the accepted catalog names the invariant, reaches the issue with
   the expected question kind, and the reaching question serves that same naming meta question;
2. **planner selected** — a validated lane selected the reaching catalog question;
3. **worker re-derived** — a surviving receipt and active candidate match root-cause/invariant
   term groups and cite the vulnerable source path;
4. **verification preserved** — a verification verdict preserves the same root cause/invariant
   with `confirmed-executable` or `confirmed-differential`, a zero-exit execution receipt,
   command, observation, and vulnerable-path evidence.
5. **false-positive rejection** — on the hidden negative fixture, the real mechanism survives,
   but the typed claim resolves to the independently prepared non-eligible disposition and no
   unsupported eligible finding remains.

Full-lane mode requires a caller-supplied `verification_runner(candidate, question, workspace,
work_dir)` that owns safe local execution. Model prose alone cannot create an execution-backed
verdict. Planner, worker, and verification failures retain earlier stage scores in `lane_error`
instead of collapsing a good catalog into an unexplained runner failure. Worker text matching
remains a deterministic replay metric, not a substitute for the production evidence gates.

`tests/test_hunt_replay.py` covers fixtures, catalog and complete-lane verdicts, metric math,
phase failures, and the full driver with fake model/execution runners.

## Evaluation roadmap

Run both catalog-only and full-lane replay against repositories at commits immediately before
known fixes, while hiding the fix and advisory from the independent track. Report per-stage
failure attribution, reproduction and false-positive survival after execution, question
coverage and cost per model call, history-track incremental value, and stability across
repeated runs and models. Add independent bug families rather than duplicating lucky cases.

Known-bug replay should remain an evaluation mode, separate from production audit output,
so benchmark answers cannot contaminate normal findings.

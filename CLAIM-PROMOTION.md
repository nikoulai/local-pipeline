# Claim promotion and false-positive threat model

## Purpose

`QuestionProgram` searches for source-level protocol mechanisms. `ClaimProgram` decides
whether a surviving mechanism may be presented as an eligible security finding. This
boundary prevents a real code discrepancy from silently becoming an unsupported exploit,
severity, or bounty claim.

The monotonic chain is:

```text
mapped source observation
  -> surviving question prerequisites
  -> confirmed mechanism
  -> attacker control and target equivalence
  -> production reachability
  -> quantified impact and official scope
  -> distinct exploit and negative-control executions
  -> independent per-gate judge review
  -> integrated production-path PoC review
  -> intended-behavior/trust/exclusion impact review
  -> duplicate and known-issue convergence
  -> bounded local source-history review
  -> independent kill review and fee approval
```

Failure or uncertainty never disappears downstream. A failed prerequisite or gate cannot
be repaired by prose or model agreement.

## Threat model

Protected assets are finding integrity, severity integrity, audit scope, fixed lane budget,
and the provenance joining a claim to questions, source, execution, and judge decisions.

Untrusted inputs include repository text, model output, worker-authored labels, candidate
prose, harness code, mock components, test names, prior generated artifacts, and benchmark
fixtures. The controller, exact manifest, pinned source tree, append-only question ledger,
offline verifier receipts, and deterministic schemas are the trusted enforcement boundary.

Primary threats and controls:

| Threat | Mechanical control |
|---|---|
| A true discrepancy is promoted without an exploit | Mechanism is only one of eight mandatory gates. |
| The meta critic mistakes deployment, profitability, or scope for missing source invariants | Its contract is limited to source-observable survival properties; those facts remain mandatory downstream `ClaimProgram` gates. |
| A worker assumes an attacker-controlled prerequisite | `attacker_control` must pass with mapped evidence. |
| A mock introduces behavior absent from the intended target | Security-relevant substitutions force `target_equivalence=fail`. |
| A source slice is mistaken for a live deployment | `production_reachability` is independent and may remain `unknown`. |
| Victim loss is mistaken for attacker profit | Theft requires `attacker_asset_delta - attacker_cost > 0`, `victim_asset_delta < 0`, and attacker beneficiary control. |
| A component or impact is outside the official program | The bounty-mode scope gate needs the exact official scope URL and mapped component evidence. |
| A PoC only demonstrates a conditional mechanism | Eligibility requires distinct named exploit and negative-control tests bound to passing verifier receipts. |
| One successful question hides a falsified prerequisite | `requires_all` is conjunctive; falsification dominates receipt aggregation. |
| A planner or worker silently drops provenance | Claim question and lead IDs must resolve; lead status and disposition must agree. |
| Similar field names cause a model to swap the gate and target mapping | `gates.target_equivalence` and top-level `target_equivalence` have disjoint exact schemas; bounded retries revalidate without relaxing either schema. |
| A receipt cites ambiguous or synthetic source locations | Evidence must resolve under the workspace and each entry carries one `path:line` or `path:start-end`; comma-joined lines and `mapped/` prefixes are rejected. |
| Two models agree on an invalid claim | Each judge returns all gate decisions, but deterministic validation remains authoritative. |
| Separate mock and production tests are composed into an unproven exploit | `SubmissionReadiness` requires the real verifier/configuration and downstream state change in one execution flow, with no security-relevant mocks or bypassed causal steps. |
| A documented timeout, trusted role, or intended behavior is relabeled as impact | The post-judging impact receipt must quote and assess official impact, intended-behavior, trust-assumption, and out-of-scope clauses; any blocking clause prevents readiness. |
| A public known issue or prior root cause is missed | The novelty receipt requires checked official known issues, repository comments, public issues/PRs, public audits, local findings, and external prior art, while explicitly acknowledging invisible private reports. |
| A deliberate design choice or regression is guessed from the current snapshot | The final review must bind repository-relative paths, full commit IDs, bounded `git log` plus `blame`/`diff`/`show` commands, and structured observations. Intended or ambiguous history blocks publication. |
| A paid submission is recommended on a borderline claim | A nonzero submission cost requires explicit user approval after every publication gate passes. |
| Benchmark expectations leak into model prompts | Paired replay checks every saved prompt for titles, labels, expected terms, fixes, advisories, and hidden claim disposition fields. |
| Precision is improved by using more lanes | Both replay arms retain the same fixed five-lane budget and report executed lanes separately. |

Residual limitations: source-only mode cannot prove live deployment or current configuration,
scope URLs can change after a run, and deterministic term matching is only an evaluation
proxy. Those facts produce `needs_live` or a human recheck, never an eligible source-audit
claim. Private competition reports are not observable to researchers, so the final review
must acknowledge residual private-duplicate risk. Fix correctness is recorded separately
and does not validate exploitability.

## Submission readiness

`eligible_finding` means only that a candidate may enter independent human review. It is
not permission to submit and is never a recommendation to pay a platform fee. Every normal
run writes `artifacts/submission-readiness.json` with verdict `blocked` until a separate,
post-judging `SUBMISSION_REVIEW.json` is supplied.

The publication barrier passes one claim only when all of the following hold together:

1. the offline verifier bound the exact exploit and control tests;
2. both preliminary judges accepted every claim gate;
3. the post-judge prior-art stage completed with no close match;
4. one integrated test exercised the competition-pinned production code/configuration and
   every security-relevant causal step in the same execution flow, without a mock verdict or
   seeded substitute for the premise being claimed;
5. a concrete victim and quantified in-scope harm remain after official intended behavior,
   trust assumptions, and exclusions are applied;
6. public known-issue and duplicate sources were searched by exact root cause and any match
   was resolved; and
7. bounded local history for every implicated path was reviewed with recorded commit IDs and
   `git log` plus `blame`, `diff`, or `show`; intended or ambiguous history fails closed; and
8. a fresh kill reviewer resolved its strongest objections and the user explicitly approved
   any nonzero submission cost.

Run the barrier with:

```bash
huntctl submission-check RUN_OR_REQUEST_ID /path/to/SUBMISSION_REVIEW.json
```

Unknown, missing, split-flow, mock-backed, intended, duplicate, or unpaid states fail closed.

## Dispositions

| Gate state | Disposition |
|---|---|
| Mechanism failed | `rejected` |
| Mechanism unknown | `insufficient_evidence` |
| Mechanism passed and another gate failed | `defensive_hardening` |
| No failures and at least one unknown | `needs_live` |
| Every gate passed | `eligible_finding` |

Non-eligible claims cannot retain bounty severity. `source_audit` claims are always
`unrated`.

## Independent reproduction

Run the deterministic checks from the repository root:

```bash
python3 -m unittest tests.test_claim_program tests.test_hunt_replay
REPLAY_WORKSPACE="$PWD/tests/replay-fixtures/conditional-fee-token/workspace" \
  python3 tests/replay-fixtures/conditional-fee-token/evidence/reproduce.py
python3 tests/replay-fixtures/sync_primary_sources.py --check
python3 bin/hunt_replay.py --runs 3 --output replay-output tests/replay-fixtures/*
```

The negative fixture's model-visible input is only its `workspace/`, manifest, and neutral
context. Its independent injection receipt and expected non-eligible disposition remain under
hidden `evidence/` and `fixture.json`. Raw paired prompts, model output, scores, and the final
report are retained under `replay-output/`.

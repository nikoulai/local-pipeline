# Evidence-first Web3 adaptation

This reference adapts the portable workflow ideas from
[`mdpsec/bug-bounty-hunting-prompts`](https://github.com/mdpsec/bug-bounty-hunting-prompts)
at commit `5ed41580564c978417d5f0105f9c92457d77f3b5`. The source project is
MIT-licensed. This is a Web3 source-audit design, not a copy of its web-testing
prompts.

## What transfers

- Treat the official program brief as the only scope authority. Discovery can
  clarify a mapping, but cannot expand authorization.
- Separate mapping, breadth, closeout, depth, triage, verification, and
  duplicate review. A later phase must not silently repair a missing earlier
  artifact.
- Record a planned test before doing it and append its terminal result after.
  This makes interruption, compaction, and resumption observable.
- Distinguish `blocked`, `partial`, and `not tested` from a tested negative.
- Require concrete attacker capability, prerequisite acquisition, vulnerable
  action, violated invariant, and impact. A working sink with an assumed
  prerequisite is not a surviving candidate.
- Use independent verification before human review. Generators do not approve
  their own findings.
- Compare duplicate identity by root cause, trust boundary, exploit primitive,
  attacker path, and likely remediation, not by title or CWE alone.
- Keep one report writer. Independent passes return evidence and structured
  verdicts rather than rewriting the candidate.

## What does not transfer

Do not introduce browser sessions, researcher accounts, HTTP proxies, email,
SMS, CAPTCHA, OOB callbacks, VPS payloads, production screenshots, or live
target requests. This server is source-only. Do not reinterpret a missing live
capability as evidence of safety.

## Required artifacts

All paths are under `audit-output/` and are untrusted working data.

| Artifact | Contract |
| --- | --- |
| `THREAT_MODEL.md` | Assets, roles, trust boundaries, invariants, and explicit assumptions. |
| `COMPONENTS.md` | Exact in-scope files grouped into components, entry points, privileged/value sinks, and cross-component edges. |
| `GOALS.md` | One observable security outcome per bounded slice. |
| `TRIED.md` | Human-readable chronological notes and commands. |
| `COVERAGE.jsonl` | Append-only coverage events for every selected or deferred cell. |
| `APPROACHES.jsonl` | Append-only mechanism-family portfolio and terminal dispositions. |
| `LEADS.jsonl` | Append-only hypotheses and their terminal evidence state. It may be empty. |
| `CLAIMS.json` | Typed claim-promotion receipt for every terminal lead, including question dependencies, eight gates, economics, target equivalence, PoC/control names, fix assessment, and deterministic disposition. |
| `CLOSEOUT.md` | Covered cells, deliberately uncovered cells, blockers, and the next best test for each gap. |
| `FINDINGS.md` | Only claims eligible under `CLAIMS.json` plus explicitly non-eligible leads and their disposition. |

`huntctl` validates the machine-readable ledgers before the independent judges.
Malformed or incomplete handoffs hold the automated gate even if both judges
like the prose.

## Coverage event schema

Each line of `COVERAGE.jsonl` is one JSON object:

```json
{"id":"cov-001","component":"Vault","surface":"withdraw","invariant":"assets debited exactly once","status":"planned","evidence":[],"blocker":"","next_test":"trace all reachable withdrawal paths"}
```

Use the same `id` for later events. The first event must be `planned`; the last
must be one of:

- `tested_no_issue`: the exact cell was tested and evidence records what was
  read or run. This is not a claim about neighboring mechanisms.
- `candidate`: a source-backed lead survives local disproof.
- `rejected`: a concrete guard or counter-hypothesis was observed.
- `blocked`: a named unavailable capability or dependency prevents the test.
- `partial`: some code path was tested, but a named remainder and next test
  remain.

Terminal `tested_no_issue`, `candidate`, and `rejected` events need at least one
evidence reference. `blocked` and `partial` need both `blocker` and `next_test`.

Coverage cells should combine a component with a concrete surface and
invariant. Useful Web3 surfaces include external state-changing entry points,
authorization transitions, accounting updates, token transfers and callbacks,
upgrade/initialization paths, oracle or bridge messages, liquidation,
rounding/precision boundaries, signatures/nonces, queues, and emergency paths.

## Approach event schema

Each line of `APPROACHES.jsonl` is one JSON object:

```json
{"id":"app-001","family":"accounting","mechanism":"rounding accumulation","surface":"Vault.convertToShares","status":"active","evidence":[],"blocker":"","next_test":"compare repeated deposits with one aggregate deposit"}
```

Allowed states are `unexplored`, `active`, `blocked`, `partial`, `confirmed`,
and `closed`. Before closeout, every approach must end at `blocked`, `partial`,
`confirmed`, or `closed`. Reopen a closed or blocked family only for a materially
different mechanism, input path, consumer, state transition, or chain.

## Lead event schema

Each line of `LEADS.jsonl` is one JSON object:

```json
{"id":"lead-001","surface":"Vault.withdraw","invariant":"one claim cannot release value twice","status":"hypothesis","evidence":[],"counterevidence":[],"blocker":"","next_test":"write a two-call Foundry proof"}
```

Allowed states are `hypothesis`, `testing`, `candidate`, `rejected`, `blocked`,
and `needs_live`. Before closeout, every lead must end at `candidate`,
`rejected`, `blocked`, or `needs_live`. A candidate or rejection needs evidence.
A blocked or live-only lead needs an exact blocker and next test.

## Claim promotion schema

`CLAIMS.json` contains `schema_version`, `evaluation_mode` (`bounty` or
`source_audit`), and `claims`. Every terminal lead has exactly one claim. Every claim
lists `question_refs` and the conjunctive `requires_all` subset, impact class, claimed
severity, structured economics where relevant, target-equivalence substitutions, named
exploit/control tests, fix assessment, and these exact gates:

- `mechanism`
- `attacker_control`
- `target_equivalence`
- `production_reachability`
- `impact`
- `scope`
- `exploit_poc`
- `negative_control`

Each gate is `pass`, `fail`, or `unknown` with a reason and evidence. Mechanism evidence
must be a mapped `path:line observation`. Disposition is mechanical: failed mechanism is
`rejected`; unknown mechanism is `insufficient_evidence`; a confirmed mechanism with any
other failed gate is `defensive_hardening`; no failures with an unknown is `needs_live`;
all pass is `eligible_finding`. Non-eligible claims cannot retain bounty severity, and
source-audit claims remain unrated.

Target-equivalence must name every security-relevant mock, token, caller, configuration,
or environment substitution and whether it exists in production. For theft, impact can
pass only when `attacker_asset_delta - attacker_cost > 0`,
`victim_asset_delta < 0`, and `beneficiary_control=attacker`. An eligible claim also requires every declared prerequisite
question receipt to survive and distinct named exploit and negative-control tests that the
offline verifier actually ran. Model agreement never validates a gate.

## Phase contracts

### 0. Scope and component map

Map only exact manifest files. Build `THREAT_MODEL.md` and `COMPONENTS.md`.
This phase describes attackable state and trust boundaries; it does not claim
bugs or safety.

### 1. Coverage plan

Create outcome-only goals and seed coverage events. In balanced mode, choose at
most four high-risk, independent slices and record every deferred component as
`partial` or `blocked` with a reason. Deep mode plans the full inventory.

### 2. Breadth sweep

Test different component/surface/invariant cells before converging on one lead.
Keep mechanism families diverse. A peer or prior result does not close an
untested variant. Append the planned event before the test and a terminal event
immediately after it.

### 3. Coverage closeout

Write `CLOSEOUT.md` from the ledgers. This phase audits the handoff; it does not
invent new findings or turn gaps into negatives. State coverage achieved,
uncovered work, exact blockers, build limitations, and the next highest-value
test.

### 4. Depth and disproof

Pursue surviving leads from raw source plus the threat model. Search for missing
prerequisites through source-visible acquisition paths, alternate callers,
roles, state creation, callbacks, related objects, replay, and chains. If the
full path remains unobservable without live state, use `needs_live`; if local
evidence disproves it, use `rejected`.

### 5. So-what triage

A surviving candidate must answer, with evidence:

1. What can the attacker control at the start?
2. How is every prerequisite acquired or created?
3. Which reachable operation crosses which trust boundary?
4. Which invariant fails?
5. What asset, authority, availability, or protocol property is affected?
6. Is the harness security-equivalent to the intended production target, with every
   substitution named?
7. Which deterministic local exploit and negative-control tests reproduce it, or what
   exact live proof is missing?
8. For value theft, what conservation equation shows positive attacker net after costs
   and negative victim net?
9. Is the mapped component and impact explicitly covered by the official scope?

Severity is impact multiplied by likelihood. A hardening observation,
unreachable sink, theoretical chain, or assumed prerequisite is not ready for
the judge gate.

### 6. Independent verification and duplicate convergence

The offline verifier and both judges remain independent. After they finish,
local prior-art retrieval supplies human-review leads only. Human duplicate
review compares root cause, component and boundary, primitive, prerequisites,
impact path, and remediation. Uncertainty is preserved; no model match can
automatically reject a candidate.

### 7. Submission readiness is a separate fail-closed state

Do not equate `eligible_finding`, judge acceptance, or a runnable unit test with
submission readiness. The post-judging publication receipt must bind one integrated
production-code/configuration execution, show concrete harm not authorized by intended
behavior or trust assumptions, complete public duplicate/known-issue checks by root
cause, and preserve the residual private-report risk. A mock verifier verdict, directly
seeded replacement for a claimed causal step, or two tests whose conclusions are merely
composed cannot pass the integrated-PoC gate. Any unresolved objection or nonzero fee
without explicit user approval blocks recommendation and publication.

## Time and interruption rules

- Spend little time on scaffolding; preserve most of the run for testing and
  verification.
- If time expires, stop starting new tests, finalize terminal ledger events,
  and write an honest closeout.
- Resume from the ledgers. Do not redo a completed cell unless new evidence
  changes its mechanism or assumptions.
- A run with no surviving candidates is useful only when its tested cells,
  gaps, and limitations are explicit.

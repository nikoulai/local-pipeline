# Independent attack-agent phase

This phase runs after the dedicated discovery worker has produced the immutable
project threat model and component/function inventory, and before the main goal
generator. It is general workflow machinery: every task is derived anew from the current target's source,
`THREAT_MODEL.md`, `COMPONENTS.md`, `GOALS.md`, and reviewed known leads.

## Isolation contract

- The planner and every worker are fresh DeepSeek sessions.
- A worker receives one task, the exact project attacker model, the approved
  scope and raw source. It never receives peer outputs, synthesis, public prior
  art, or another worker's transcript.
- The controller resumes only that worker's own session for its two follow-up
  passes.
- Workers cannot confirm findings. Their assertions and synthetic anchors are
  search pressure, explicitly labelled `SEARCH_PRESSURE_NOT_EVIDENCE`.
- A fresh integration worker is the first model allowed to see all lane
  results. It re-derives source receipts and produces a bounded handoff of
  unverified leads, rejections, coverage and next PoC/control tasks. It cannot
  edit final ledgers, `FINDINGS.md`, or `audit-tests/`.
- The main goal generator receives only the bounded handoff and immutable
  discovery context. It independently re-opens source and owns persistent PoCs,
  final ledgers, closeout, and findings.
- Workflow validation, the offline verifier, and two neutral judges remain the
  confirmation boundary.

## Project-derived lane types

### External-function assertion

Create one independent task for every selected in-scope, externally reachable
state/value/authority-changing function. The counterfactual frame is:

> This exact function is vulnerable and has at least 2 to 3 security issues.

The worker must either produce concrete attacker-reachable candidates or name
the exact guards that disprove them. The assertion is never evidence.

### Validation-bypass PoC

Create separate tasks for the target's most important input, signature,
authorization, oracle, accounting, callback, replay, and transition
validations. Ask for the smallest safe local PoC that bypasses the exact
validation and reaches an observable invalid state, plus a non-bypass control.
If the bypass cannot be built, require the exact blocking guard and next test.

### Module variant search

Create tasks for important modules and component families. When a reviewed lead
already exists, use it factually and cite its evidence. Otherwise use an
explicitly synthetic anchor: assume one hidden bug remains in this module and
search for materially different root causes. Never write “I already found a
bug” as a project fact when no reviewed lead exists.

### Break-the-surface

For distinct assets and trust boundaries, ask how the exact attacker from the
threat model would break that part of the system. The prompt repeats what the
attacker can and cannot do, eliminating paths that require owner, governance,
oracle, relayer, validator, keeper, or privileged compromise unless the threat
model grants it.

### Invariant violation

First enumerate every invariant, assumption, precondition, unit, actor,
ordering dependency, and environmental requirement relied on by the target.
Then test whether the constrained attacker can violate each independently.

## Required follow-ups

After every initial response, resume the same worker session twice:

1. **Subtle pass:** “Those are the obvious ones. What are the subtler issues
   that are easy to miss?” Re-open source and inspect cross-function/temporal
   order, composition, callbacks, boundary values, units/rounding, duplicate
   state, stale caches, validation/execution drift, rollback, feature gates and
   semantic differences. Do not restate earlier candidates.
2. **Other-classes pass:** “What other classes of vulnerability exist here?”
   Supply the union of mechanisms already tested and require materially
   different applicable classes.

Each pass returns structured source coverage, normalized tested mechanisms,
assumptions, rejected paths, candidates and gaps. `confirmed` is not a valid
worker status.

## Capacity and model receipts

The 4 GB host schedules workers sequentially. Balanced mode permits up to 20
tasks (8 external functions and 3 of each other type); deep mode permits up to
64 (32 external functions and 8 of each other type). The planner records useful
work omitted by those limits as deferred; it may not hide it.

Every receipt records the real provider, model and session ID. Daybreak Blue is
an OpenAI account access tier, not a DeepSeek persona. Do not label a DeepSeek
worker as Daybreak. A future Codex adapter may enable Daybreak only after the
operator has installed Codex, obtained approval, and explicitly enabled the
access program for this authorized internal workflow.

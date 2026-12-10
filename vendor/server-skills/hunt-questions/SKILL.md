---
name: hunt-questions
description: Generate, criticize, schedule, or review local-pipeline's typed protocol question program from mapped source and threat-model artifacts. Use for question architect, critic, or decomposer work, question coverage and deferrals, or model routing; not for confirming vulnerabilities.
---

# Hunt Questions

Build source-answerable hypotheses for the existing audit scope. Questions are
planning provenance, never findings or proof.

## Required inputs

Use the reviewed manifest, `THREAT_MODEL.md`, `COMPONENTS.md`, exact mapped source,
and the typed history-status artifact. Do not use a fix, advisory, benchmark label,
or expected answer as model-visible input.

## Per-hunt question blueprint (before any model call)

The controller first compiles a deterministic blueprint (`bin/question_blueprint.py`). It
fingerprints the mapped source, with comments and string literals blanked, against a
registry of expert domains: EVM access control, token accounting, vaults, lending,
AMM/oracle, cross-chain messaging, signatures, ZK circuits, cryptographic primitives,
consensus, service authorization, native parsing, wallets, governance, and staking. A
cross-cutting survival core always applies.

The result is a short list of typed `ob-*` obligations. Each one names an expert route with
its tier, outcome class, survival property, expert questions, absence probe, and `path:line`
signal evidence. Treat obligations as a required floor of routes, never as evidence. Preview
one with `python3 bin/question_blueprint.py --repo <checkout> --include <paths...>`.

## Isolated roles

1. The strong architect emits only 1–5 protocol-fatal survival invariants and
   source-answerable meta questions. Trace state, value, authority, validity, and
   agreement flows and cite exact mapped paths and symbols. Under a blueprint it also
   returns `blueprint_coverage`, with one disposition per obligation:
   - `covered` by the meta question whose invariant the route breaks;
   - `not_applicable` with 1–4 resolving source points, including a signal file;
   - `deferred`, for tier 2 only.

   One invariant normally covers several routes. Project-specific invariants beyond the
   blueprint remain welcome.
2. A fresh-context critic searches for omitted, overlapping, generic, or
   source-unanswerable invariants, and raises `blueprint_gap` for a weak obligation
   disposition. Each omitted invariant must name its `attacker_path` and exactly one
   written security `outcome`; a correctness property outside the documented security
   contract is not an omission, even when source can answer it. Model agreement is not
   validation.
3. Only after acceptance, the cheaper decomposer turns each assumption into
   absence, bypass, and history-variant questions while preserving strict
   independent versus history-informed provenance. It instantiates the blueprint's
   expert questions as seeds and returns `obligation_links`, which bind every covered
   tier-1 obligation to a catalog question serving its covering meta question.

## Controller-owned gates

The typed `QuestionProgram` interface owns generation, deterministic validation,
scheduling, and outcomes. It must reject unresolved paths or symbols, missing or
cyclic parents, duplicate assumptions, missing absence coverage, silently dropped
meta questions, or uncovered critical components/trust boundaries without a
structured deferral. It keeps audit breadth and lane count fixed and bases adaptive
follow-ups on normalized mechanism IDs and evidence receipts, not worker prose.

It also rejects a missing or duplicated blueprint disposition, a deferred tier-1
obligation, and a covered tier-1 obligation with no linked question.

Persist the catalog, meta document, critique, coverage matrix, blueprint and
fingerprint, blueprint coverage, `QUESTION_BLUEPRINT.md`, `QUESTION_LOG`, and resolved
runner/model/provider usage. A selected question needs an evidence receipt;
a non-selected required cell needs a typed deferral.

Every completed worker pass must persist its typed receipt, not only a completion
marker. Downstream `ClaimProgram` treats a claim's `requires_all` question IDs as a
conjunction: any falsified receipt dominates, a blocked receipt prevents eligibility,
and only all-surviving prerequisites can support promotion. This dependency binding
does not expand question count or lanes.

Read [model routing](references/model-routing.md) before assigning role runners.
If a host Workflow tool is used, inspect its live callable schema and pass typed
artifacts only. Never invent Workflow arguments or claim a call occurred.

Worker answers still require raw-source re-derivation, target-equivalence and attacker
control checks, deterministic exploit/control verification, quantified impact, and
scope validation. This skill does not confirm vulnerabilities.

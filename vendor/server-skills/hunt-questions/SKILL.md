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

## Isolated roles

1. The strong architect emits only 1–5 protocol-fatal survival invariants and
   source-answerable meta questions. Trace state, value, authority, validity, and
   agreement flows and cite exact mapped paths and symbols.
2. A fresh-context critic searches for omitted, overlapping, generic, or
   source-unanswerable invariants. Model agreement is not validation.
3. Only after acceptance, the cheaper decomposer turns each assumption into
   absence, bypass, and history-variant questions while preserving strict
   independent versus history-informed provenance.

## Controller-owned gates

The typed `QuestionProgram` interface owns generation, deterministic validation,
scheduling, and outcomes. It must reject unresolved paths or symbols, missing or
cyclic parents, duplicate assumptions, missing absence coverage, silently dropped
meta questions, or uncovered critical components/trust boundaries without a
structured deferral. It keeps audit breadth and lane count fixed and bases adaptive
follow-ups on normalized mechanism IDs and evidence receipts, not worker prose.

Persist the catalog, meta document, critique, coverage matrix, `QUESTION_LOG`, and
resolved runner/model/provider usage. A selected question needs an evidence receipt;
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

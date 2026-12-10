# Stage 5.4 — Question blueprint (per-hunt metaframework)

The question program (Stage 5.5) asks a strong architect for 1–5 protocol-fatal survival
invariants. On its own, the architect decides which expert perspectives apply. When it
silently skips a whole domain (for example witness binding in a circuit, digest binding in a
signature path, or per-handler authorization in a service), nothing deterministic notices.
The blueprint closes that gap before any model writes a question. It adds **no model call**.

## Inputs

**Reads:** the exact mapped source (comments and string literals blanked), the immutable
`THREAT_MODEL.md` and `COMPONENTS.md`, and the validated `question-history.json`.

**Never reads:** fixes, advisories outside the history artifact, findings, judge output,
replay expectations, or another run.

## Steps

1. **Fingerprint** (`fingerprint_target`). Every registry domain has source signals:
   identifier-level patterns such as `assign_advice`, `ecrecover`, `convertToShares`,
   `CheckTransaction`, or `req.params`. A domain may also limit itself to certain file
   suffixes. Each hit records `path:line`. Threat-model prose counts only as weaker
   documentary signal and cannot select a domain alone.
2. **Select domains** (`compile_blueprint`). A domain applies when it reaches its distinct
   source-signal threshold and at least one of its invariant families has its precondition
   in source. A domain with anchors also needs one domain-defining anchor signal to fire, so
   generic words such as `claim`, `reserve`, or `epoch` cannot select it. Domains are ranked
   by how many scoped files carry their signals, then by signal diversity. Balanced hunts
   keep the top 3 specialized domains and deep hunts keep 8. The
   cross-cutting `core` domain always applies. Every excluded domain records its reason.
3. **Compile obligations.** Each applicable invariant family becomes an `ob-*` obligation.
   An obligation carries a tier, a protocol-fatal outcome class, its survival property, the
   questions a domain expert always asks, a missing-enforcement probe, signal evidence, and
   linked history items. Tier-1 obligations sort first, and caps apply (balanced 8, deep 24).
   Overflow and missing preconditions are recorded, never silently dropped. If no
   specialized domain applies, the `core` survival routes become tier 1.

## Contract imposed on the question program

- **Architect:** sees only the fingerprinted lenses and must return `blueprint_coverage`
  with one disposition per obligation:
  - `covered` names the meta question(s) whose invariant the route would break;
  - `not_applicable` gives 1–4 resolving source points, including a file where the signal
    fired;
  - `deferred` is allowed for tier 2 only.

  Obligations are routes, not meta questions, so one survival invariant normally covers
  several. The blueprint is a floor, not a ceiling: novel project-specific invariants are
  still welcome.
- **Critic:** may reject weak dispositions with `blueprint_gap`. The revision prompt maps
  that code to a deterministic correction.
- **Decomposer:** receives the expert questions as decomposition seeds. It must return
  `obligation_links` that bind every covered tier-1 obligation to at least one catalog
  question serving a covering meta question.

The catalog schema (version 2) does not change. `blueprint_coverage` and `obligation_links`
are split off by the controller and persisted separately.

## Outputs

- `artifacts/question-framework/fingerprint.json`: raw signal hits with locations.
- `artifacts/question-framework/blueprint.json`: selected and excluded domains,
  obligations, and families that were not compiled.
- `artifacts/question-framework/blueprint-coverage.json`: dispositions and links.
- `audit-output/QUESTION_BLUEPRINT.md`: the human-readable blueprint with dispositions.
- `receipt.json`: a `blueprint` block with domains, counts, and the fingerprint hash.

`HUNT_QUESTION_BLUEPRINT=0` restores the unconstrained architect. Preview a scope with
`python3 bin/question_blueprint.py --repo <checkout> --include <paths...>`.

## Measurement

Measure the blueprint with a paired replay of the same fixtures. Only the blueprint
differs between the two arms:

```sh
python3 bin/hunt_replay.py --baseline new --candidate blueprint --runs 3 tests/replay-fixtures/*
```

`tests/test_question_blueprint.py` also checks offline that each real pre-fix fixture routes
to the expert family owning its broken property, using technology signals only.

## Fail-closed rule

A blueprint is planning provenance. It cannot establish a finding, severity, a claim gate,
or reachability, and finding judges never see it. These failures stop question generation
after the bounded corrections:

- a missing or duplicated disposition;
- a deferred tier-1 obligation;
- a `not_applicable` claim without resolving source points;
- a covered tier-1 route with no linked question.

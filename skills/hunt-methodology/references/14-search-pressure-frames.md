# Cross-cutting — Search-pressure frames

Ten named frames raise recall in generators and workers. They are **not evidence**, do not alter any goal's completion condition, and are **withheld from both finding judges** (the judges' manifest omits the attack profile, and the raw biased prompts are on their deny-list).

| Frame ID | Text given to the model |
|---|---|
| `assert_existence` | Assume at least one implementation mistake exists in this exact surface and search for it. This is search pressure, not evidence and not permission to invent a finding. |
| `exploit_not_assessment` | Ask how to trigger the invalid outcome and build the smallest safe exploit/control test; do not stop at a qualitative assessment. |
| `red_team_role` | Work as the threat model's constrained adversary seeking material impact, not as a generic reviewer producing completeness observations. |
| `known_bug_anchor` | Use only verified entries in `KNOWN_LEADS.md` as factual anchors for variant search. If none apply, use the explicitly counterfactual frame "assume one hidden bug remains in this surface"; never present that frame as a project fact. |
| `invert_question` | For each exposed transition ask "how can the constrained attacker break this invariant?" rather than "is this secure?". |
| `invariant_decomposition` | First enumerate the surface's concrete assumptions, preconditions, and invariants; then attempt to violate each one separately with a reachable sequence. |
| `assume_developer_mistake` | When code looks intentional, test the alternative hypothesis that a sign, unit, actor, order, state transition, or boundary condition is mistaken before rationalizing it as correct. |
| `compare_known_good` | Where the profile names a standard or known-good pattern, compare semantics and security checks against it; do not import assumptions from a merely similar implementation. |
| `tail_search` | After the obvious pass, perform two explicit "what else?" rounds: exclude already-tested mechanisms and explore subtler cross-function, temporal, compositional, and rounding paths. |
| `constrain_attacker` | Honor the exact attacker capabilities and non-capabilities in the threat model for every path; a stronger attacker is counterevidence, not a finding. |

## The attack profile

`audit-output/ATTACK_PROFILE.md` is staged immutably for planned goal runs. Its header states plainly:

> This profile is an operator-reviewed search prior derived from the threat model. It is not evidence that a bug exists, does not alter the goal's completion condition, and must not be shown to the independent finding judges.

Sections: project types; applicable bug-class priors (each with *why applicable*, *constrained attacker path*, *invariant to challenge*, *project evidence*, optional *known-good comparison*); the selected search-pressure frames; explicitly excluded or unsupported priors.

## Protocol given to the generator

> Execute this protocol separately for each applicable prior. Record the prior and mechanism in `APPROACHES.jsonl` **before** testing it, then close it only with source or executable counterevidence. **A pressure frame cannot satisfy the goal, establish severity, or replace the safe exploit and non-exploit control.**

Legacy goal with no reviewed profile:

> Derive a small set of project-specific hypotheses only from `THREAT_MODEL.md` and the exact source, record them as planned `APPROACHES` entries, and do not substitute a generic bug-class checklist for the selected goal.

## Why the separation matters

The generator is deliberately biased toward finding something; the judges are deliberately not. If a frame leaks into judgment, the bias that raised recall also raises false acceptance — the pipeline's whole precision argument collapses. Keeping frames generator-only is what lets the method push hard on recall without paying for it in false positives.

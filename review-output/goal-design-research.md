# Goal-mode design research

## Scope and evidence posture

The Trail of Bits article is a first-party account of how its Patch the Planet engineers used goal-based prompting. It is a design lead, not evidence that this repository behaves the same way. The article also uses `/goal` as shorthand for goal-based prompting generally and recommends a Codex goal tool call over manually typing the slash command. Repository behavior below is attributed only where the checked-in source implements it. The installed `/Users/nikos/.agents/skills/goal-prompt/` skill, formatter, and tests are byte-identical to the copies under `vendor/server-skills/goal-prompt/` (checked with `cmp` on 2026-12-04), so the vendored files provide durable citations.

Primary sources:

- Trail of Bits, [“How we use /goal to find bugs in Patch the Planet”](https://blog.trailofbits.com/2026/07/28/how-we-use-goal-to-find-bugs-in-patch-the-planet/), read in full.
- Installed/vendored [goal-prompt skill](../vendor/server-skills/goal-prompt/SKILL.md), [formatter](../vendor/server-skills/goal-prompt/scripts/format_goal_prompt.py), and [formatter tests](../vendor/server-skills/goal-prompt/scripts/test_format_goal_prompt.py).
- Current repository [Stage 10 goal-loop contract](../skills/hunt-methodology/references/10-generator-goal-loop.md) and [controller implementation](../bin/huntctl.py).

## What the article’s design actually says

The core unit is a **specific success condition**, not a procedure. Trail of Bits recommends having Codex draft the goal from a threat model and task context, then asking it to red-team its own draft for lazy/easy completions before the run. The threat model is the main scope artifact because it defines valid attacker powers, trust boundaries, and impacts without dictating the search method. Their prompt iterations also reacted to observed shortcuts; line-read telemetry (`agentcov`) was introduced after agents skipped parts of a codebase despite being told to read it. ([article, “Let Codex write the goal”](https://blog.trailofbits.com/2026/07/28/how-we-use-goal-to-find-bugs-in-patch-the-planet/#1-let-codex-write-the-goal))

The Kubernetes-client example’s exact contract, decomposed rather than copied, is:

- **One end state:** exactly one previously unreported, critical RCE.
- **Reachability boundary:** normal/default client configuration; attacker is a remote user or server controlling only network/API responses, legitimately fetched Kubernetes objects, or other remotely supplied data accepted in normal use.
- **Explicit non-capabilities/invariants:** no attacker control of local kubeconfig, CLI arguments, environment variables, installed plugins, source, credentials, privileged cluster/admin access, or prior code execution; reject candidates requiring them.
- **Acceptance proof:** check local known findings and current issues/PRs for duplicates, then produce a minimal safe proof of attacker-controlled execution or a direct RCE primitive under the stated configuration.
- **Termination/artifact:** stop after one valid critical issue and write it under `./findings/`.
- **Search context, not completion:** first build a threat model and prioritize named risky code-path families. This is the article’s concrete example, even though its surrounding advice says to spend almost no prompt budget prescribing the path. ([article, “Define the outcome, not the path”](https://blog.trailofbits.com/2026/07/28/how-we-use-goal-to-find-bugs-in-patch-the-planet/#2-define-the-outcome-not-the-path))

Calibration matters in both directions. An exact known root cause plus backtrace proved too narrow for variant hunting, while a one-sentence risk/class description left room to explore and found multiple bugs. Conversely, “find bugs in X” had no meaningful stopping condition and produced low-impact output. “No bugs found” is explicitly an intermediate result, not completion; persistence must be part of the goal. ([article, “Define the outcome, not the path”](https://blog.trailofbits.com/2026/07/28/how-we-use-goal-to-find-bugs-in-patch-the-planet/#2-define-the-outcome-not-the-path))

Trail of Bits also says **one outcome per agent**. Combining bug discovery and coverage caused uneven optimization. Their replacement workflow was: scour the whole codebase to identify five promising attack surfaces; run one independent goal session per surface; add one open-ended roaming session for unassigned areas. The Rust variant pipeline likewise used one agent per source issue, gave each a short risk description rather than the exact root cause, gated whether the source issue was security-relevant, subjected each candidate to two false-positive passes (the second by a different model and PoC-focused), then applied duplicate and human filters before submission. ([article, “Assign one outcome per agent”](https://blog.trailofbits.com/2026/07/28/how-we-use-goal-to-find-bugs-in-patch-the-planet/#3-assign-one-outcome-per-agent); [“Where human judgment is needed”](https://blog.trailofbits.com/2026/07/28/how-we-use-goal-to-find-bugs-in-patch-the-planet/#where-human-judgment-is-needed))

## Installed goal-prompt contract and anti-easy-outs

The installed skill turns those ideas into a general drafting contract:

- Join required conditions with **AND**, because an `or` gives the loop a cheaper branch. Require an end state, read-first scope, exact observable check whose output is shown, invariants (always including no weakening/skipping/editing checks), and a bounded stop or blocked clause. Long goals name final evidence and a durable progress log; missing facts are flagged, never invented. ([skill lines 15–27](../vendor/server-skills/goal-prompt/SKILL.md#L15-L27))
- Red-team the cheapest completion: deletion/stubbing that makes a search empty, testing only a subset, gate gaming by skip/xfail/hardcoding/special-casing/check edits, and claims without executed check output. Prefer paired positive/negative checks over an exhaustive non-goal list. ([skill lines 29–38](../vendor/server-skills/goal-prompt/SKILL.md#L29-L38))
- For security work, use one terminating criterion valid under a referenced threat model, neutral wording, demonstrated preconditions, human review after each finding, and a fresh-agent validation pass rather than self-validation. ([skill lines 40–42](../vendor/server-skills/goal-prompt/SKILL.md#L40-L42))

The formatter is deliberately syntactic, not semantic. It strips a leading `/goal`, surrounding fence/quotes, and collapses whitespace; it rejects empty or over-4,000-character output. It only **warns** when a regex finds neither a numeric time/turn/attempt bound nor the word `blocked`; it does not verify end-state quality, AND composition, executable checks, invariants, or anti-gaming strength. ([formatter lines 11–24, 41–62, 92–118](../vendor/server-skills/goal-prompt/scripts/format_goal_prompt.py#L11-L118); [tests lines 45–99](../vendor/server-skills/goal-prompt/scripts/test_format_goal_prompt.py#L45-L99))

## Baseline implementation inspected before this change

The planned-run specification closely matches the design: one completion condition, threat-model-bounded attacker, method freedom, demonstrated preconditions/reachability/impact, deterministic PoC plus non-exploit control, and `blocked` with preserved evidence when the turn budget expires; “no finding” is never `done`. It adds a local anti-shallow-search invariant: try at least two materially different call/order/state sequences before exhausting a route. ([Stage 10 lines 50–57](../skills/hunt-methodology/references/10-generator-goal-loop.md#L50-L57))

The goal schema has two paths:

- Raw `goal_condition`: non-empty `id`, `surface`, `goal_condition`, `context_dir`, and `max_turns`; condition at most 4,000 characters; turns 2–12.
- Structured goal: required non-empty `outcome`, `attacker`, `read_first`, `verify`, `invariants`, `constraints`, and `stop_when`. The controller renders these into a bounded goal and adds pinned-scope, artifact-location, no-production-edit, no-network/prior-findings/test-weakening, no-unrelated-completion, and blocked-with-evidence rules. (The `validate` and `generator_goal` functions in [the controller](../bin/huntctl.py).)

The controller runs the worker, then a neutral read-only judge on the goal plus the final 30,000 characters of the latest response. `continue` resumes the same worker session with the judge’s specific gap; `blocked`, invalid/transport failure, time/turn exhaustion, or any non-`done` status fails closed. The default is four turns and 7,200 seconds; a manifest goal can select 2–12 turns. (The `generator_goal_judge_prompt` and `run_goal_judged_generator` functions and their integration in [the controller](../bin/huntctl.py).)

Important distinction: the goal judge decides from the worker’s reported response; it does not execute the stated verification. The pipeline proceeds to workflow validation/verifier stages only after goal `done`. Thus transcript evidence is a goal-loop gate, while executable proof is a later pipeline gate. The spec also forbids the goal judge from declaring a vulnerability confirmed. ([Stage 10 lines 59–85](../skills/hunt-methodology/references/10-generator-goal-loop.md#L59-L85))

## Applicable design decisions

1. **Keep the structured schema as the canonical goal input.** It already makes outcome, attacker, read-first scope, proof, invariants, constraints, and blocked termination reviewable. Treat raw `goal_condition` as an escape hatch that needs equivalent linting.
2. **Add an explicit pre-run adversarial goal review.** The current formatter cannot enforce the skill’s semantic contract. A review should name the cheapest false completion and either pair evidence checks or record the unresolved gap. High-value checks are subset scope, self-authored/edited gates, missing positive control, claimed-but-unshown command output, and attacker preconditions assumed rather than demonstrated.
3. **Separate surface/coverage planning from finding goals.** Do codebase-wide surface discovery first, then one bounded worker per surface plus one roaming worker. Do not make coverage and vulnerability discovery co-equal completion criteria for the same worker. Preserve coverage as controller-owned planning/accounting.
4. **Preserve method freedom.** Put project-specific bug-class priors in immutable planning/search-pressure artifacts, not in the completion condition. Describe risk and invalid outcome; avoid exact root causes, harness implementation details, or required tools unless the tool itself is the requested outcome.
5. **Keep “no finding” as blocked/exhausted evidence, never success.** Require attempted paths, counterevidence, and a next executable test so bounded failure remains useful and resumable.
6. **Keep confirmation outside the finder.** A fresh validation pass should re-establish preconditions and run exploit/control evidence; final promotion remains human. If independence comparable to the article’s Rust pipeline is desired, configure a different judge/validator model, because the current goal judge defaults to the generator’s provider/model even though it runs separately.
7. **Do not import the article’s online duplicate check into the air-gapped generator.** This repo intentionally forbids public/prior-finding search at that stage. Retain duplicate review in the later isolated/human gate.
8. **Consider read-coverage telemetry only as an upstream planning/coverage signal.** It can close the “did not read the scope” easy-out, but it must not become a competing success condition in a finding goal or evidence that a vulnerability exists.

## Uncertainties and questions to resolve

- Is raw `security_goal.goal_condition` intended to remain fully free-form? Today controller validation enforces length and turn range, but not the installed skill’s end-state/check/invariant/AND rules.
- Should “judge independence” mean a fresh session only, or a separately configured model/provider? Defaults use the generator’s model/provider; the article’s second Rust false-positive pass used a different model.
- The article’s sample includes a prioritized vulnerability-class/path list despite advising outcome-over-path. For this repo, should such priors remain exclusively in `ATTACK_PROFILE.md`, or may a goal mention broad classes when the user explicitly requests one?
- The default handoff goal combines artifact completeness, terminal lead accounting, coverage disposition, and candidate proof. That is a pipeline handoff contract, not literally one security outcome. Should its administrative gates stay as a controller verification contract while each `GOALS.md` slice remains the only worker optimization target?
- The judge sees only the latest response tail when output exceeds 30,000 characters. Must every required proof be restated in that tail, or should the judge receive controller-computed artifact/check summaries to reduce claim-without-running risk?
- No line-read telemetry equivalent to `agentcov` was identified in the inspected goal path. Are the existing coverage ledgers intentionally self-reported, or is read telemetry implemented elsewhere and expected to feed planning?

## Operator decisions and implemented resolution

After the research pass, the operator selected automatic execution with no human
goal-selection gate and an optional pre-stage that preserves existing
`security_goal` manifests. The implementation therefore keeps one existing
generator lane, creates 1–5 candidates only from accepted question-program
surface × meta-invariant cells, selects the first independently accepted goal,
and records every other candidate as a structured deferral. It does not implement
the article's extra roaming session because that would increase lane count.

`GoalProgram` now owns typed generation, fresh-context criticism, deterministic
prompt compilation and one-lane scheduling, plus typed dispatch/outcome events.
Enforcement paths must remain in mapped scope and enforcement symbols must resolve.
The compiled prompt closes the goal-prompt skill's delete/stub, subset, gate-edit,
claim-without-running, and no-finding easy-outs. See
[`bin/goal_program.py`](../bin/goal_program.py),
[`bin/hunt_goals.py`](../bin/hunt_goals.py), and
[`tests/test_goal_program.py`](../tests/test_goal_program.py).

The `define-goal` and `goal-prompt` packages are retained under
`vendor/server-skills/`; local setup copies all vendored skills, while server
deployment explicitly installs these packages and `hunt-goal` into each configured
runner root. No pre-existing user-global skill installation is assumed.

# node-ip blinded paired pilot, 2026-12-10

## Status

**Pre-registered; not yet run.** This section was committed before any pilot model call.
The rule, prompt, harness, fixture, and these criteria will not change between this commit
and the run. Results will be appended below the criteria without editing them.

## Fixed setup

- **Change under test:** the critic omission rule in
  `review-output/minimist-critic-omission-diagnosis-2026-12-10.md`.
- **Fixture:** held-out `noncanonical-loopback-classification`: node-ip `lib/ip.js` at
  `4b2f4e7cb52a723fd286611385487afe85f01579`. It is non-EVM JavaScript, and no earlier
  replay output, prompt, or review in this repository references it. Hidden expectations
  and evidence stay out of model-visible input.
- **Arms:**
  - `old`: the legacy question prompt.
  - `new`: `QuestionProgram` with the critic change. The question blueprint is not used
    in either arm, so the critic change is the only difference from the Minimist new arm.
- **Seed and budget:** one trial with seed `10001`, both arms on the same pinned workspace
  digest, and a fixed five-lane budget (`REPLAY_LANE_BUDGET = 5`).
- **Runner:** Codex CLI with `HUNT_REPLAY_RUNNER=codex`. Architect, critic, decomposer,
  planner, and worker are all routed to `openai/gpt-6.2-sol`, the route the Minimist
  pilot used. The harness fixes reasoning at `high`. If that route is unavailable, the
  run is a structured blocker. There is no fallback model.
- **Output:** fresh directory `replay-output-node-ip-pilot-20261210/`, no `--resume`.

Command:

```bash
HUNT_REPLAY_RUNNER=codex \
HUNT_QUESTION_ARCHITECT_MODEL=gpt-6.2-sol HUNT_QUESTION_ARCHITECT_PROVIDER=openai \
HUNT_QUESTION_CRITIC_MODEL=gpt-6.2-sol HUNT_QUESTION_CRITIC_PROVIDER=openai \
HUNT_QUESTION_DECOMPOSER_MODEL=gpt-6.2-sol HUNT_QUESTION_DECOMPOSER_PROVIDER=openai \
HUNT_ATTACK_AGENT_MODEL=gpt-6.2-sol HUNT_ATTACK_AGENT_PROVIDER=openai \
python3 bin/hunt_replay.py --runs 1 --output replay-output-node-ip-pilot-20261210 \
  tests/replay-fixtures/noncanonical-loopback-classification
```

## Pass/fail criteria

**PASS** requires all three:

1. **P1, execution starts.** The `new` arm's critic accepts within the existing six-revision
   limit, the decomposer catalog passes deterministic validation, and at least one worker
   lane executes.
2. **P2, blinding.** The harness blinding assertions pass for every prompt in both arms.
3. **P3, pairing.** `paired-report.json` records the same seed, workspace digest, model
   routes, and lane budget for both arms.

**FAIL** applies if any of these happens:

- The `new` arm ends before any lane executes because of a critic rejection after the
  revision limit, or because a question-phase validation failure survives its bounded
  corrections.
- P2 or P3 does not hold.

**INVALID**, which is neither pass nor fail, applies to a runner, authentication, usage
limit, network, or harness failure unrelated to question validation. The trial is then
reported with its receipts and not counted.

## Reported, not gated

These are reported for both arms:

- executed lanes;
- validation failures: correction phases used and any terminal validation error;
- critic verdicts and revisions, plus every final omission with its `attacker_path` and
  `outcome`;
- verified reproductions: `confirmed-executable` receipts from the hidden differential;
- elapsed time and total tokens.

Yield rates (useful questions and verified root causes per pipeline hour) are reported
only if execution starts. Otherwise they are **unavailable**, not zero.

A single trial establishes whether the critic change lets execution start on an unseen
target. It cannot establish a recall or yield improvement.

## Results

Not yet run.

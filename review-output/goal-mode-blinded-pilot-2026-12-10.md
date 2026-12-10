# Goal-mode blinded paired pilot, 2026-12-10

## Status

**Pre-registered in the commit that adds this file. It is pushed before any pilot model
call.** The results section is added afterwards, and the criteria below are not edited.

## Amendment before any model call

The pre-registration was pushed at `77acda0`. The reproducer self-check then exited 0.
Two of the fixture's own execution tests failed, which showed that candidate mode was
too lenient. A candidate that only wrote "accepts `;`" donated the bare `;` as a probe.
As a cookie name, that probe serializes to `;=v`, and the reproducer counted this as
injection.

The rule now counts only a different non-empty cookie name, or an extra recognized cookie
attribute: Expires, Max-Age, Domain, Path, Secure, HttpOnly, SameSite, Partitioned, or
Priority. User agents ignore unrecognized or empty segments. Tests:
`CookieReproducerLogicTests.test_bare_delimiters_and_unknown_segments_are_not_injection`
and `CookieReproducerExecutionTests.test_candidate_naming_only_the_delimiter_is_unconfirmed`.

The probe-free test candidate also carried a backticked `;` in its evidence. It now has
none. The criteria, arms, routes, seed, and budgets are unchanged. This amendment is
pushed before the first pilot model call.

## Evidence before the pilot

All recorded goal runs are on the hunt server (`/var/lib/web3-hunter/runs/`, target
`intmax-rollup-cli`, a generic-source TypeScript bounty target, 2026-12-07). None of them
shows an unfixed goal-critic or goal-architect failure:

| Run | What failed | Raw evidence | Current code |
|---|---|---|---|
| `20261207T140331Z` | Goal architect, after its one correction | `goal-program/architect*`: the architect emitted `schema_version` 1 and restated the project and attacker model. Error: "goal architect changed the accepted attacker model" | Fixed. Schema 2 has the controller bind the project and attacker model (`bin/goal_program.py`, the architect validator in `generate`). |
| `20261207T145044Z` | Infrastructure | `error.json`: `FileNotFoundError` for `question-catalog.json` in `security_goal_generation` | Fixed. `load_goal_question_catalog` restores the catalog from the trusted continuation source. |
| `20261207T145324Z` | Nothing in goal mode | The critic passed on its first review with no issues and no omissions. 5 candidates, 4 deferred, `goal-001` selected. Architect and critic both ran on `opencode/ollama/deepseek-v4-pro:cloud`. | n/a |
| `20261207T145826Z` (continuation of `145324Z`) | Claim handoff after the goal lane | The judge returned `done` at turn 1. Then "claim validation failed: claims[0] has unknown question dependencies". `CLAIMS.json` `claims[0].question_refs` was `["mq-001"]`, but `QUESTION_LOG.jsonl` generated only `qi-001`…`qi-011`. | Fixed. `GoalProgram.concrete_question_refs` compiles the selected cell into `qi-*` IDs, and the generator rules allow only those. |

Because nothing in goal mode was still failing, the pilot runs first. Any goal-mode
change must come from its raw artifacts.

## Pre-pilot runner fix (from receipts, not from the pilot)

The pilot routes every phase through Codex. Static inspection plus existing raw receipts
show that a Codex generator could never reach a second goal turn:

- Every Codex `usage.json` under `review-output/receipts/node-ip-pilot-20261210/` has
  `"session_id": ""`. In each one, the matching `agent-raw.txt.jsonl` starts with
  `{"type":"thread.started","thread_id":"…"}`, and `CodexRunner.finalize` did not read
  `thread_id`.
- `codex-cli 0.174.0` `exec` has no `--resume` flag. Resume is `codex exec resume
  [SESSION_ID] [PROMPT]`, it reads stdin only through `-`, and it accepts neither `--cd`
  nor `--sandbox`.
- The runner passed `--ephemeral` on every call, so no session file existed to resume.

`run_goal_judged_generator` stops when a turn returns no session id ("generator turn
produced no session id"). Every Codex goal lane therefore ended as `worker_failed` before
its first judge verdict.

The change:

- `finalize` reads `thread_id`.
- A resumed turn runs `codex exec resume … <id> -`, with the sandbox passed as
  `-c sandbox_mode=…`.
- Only a session marked `resumable` is persisted.
- `run_agent_prompt` keeps `-` on resumed Codex turns.
- The production goal loop marks generator turns `resumable` and leaves judge turns
  ephemeral.

The argv for a one-shot Codex call is unchanged. Tests:
`tests/test_hunt_runners.py::CodexRunnerTests` and
`tests/test_goal_program.py::GoalJudgedGeneratorTests`.

## Fixed setup

- **Fixture:** held-out `serialized-cookie-attribute-injection`, which is jshttp/cookie
  `index.js` at `26031e362d8473112b24a76c7c03b45ef7576d61`. It is non-EVM JavaScript, and
  no earlier replay, prompt, or review in this repository references it. Hidden
  expectations and evidence stay out of model-visible input. Before any model call, the
  hidden reproducer's standalone self-check must exit 0. If it does not, the pilot does
  not start.
- **Arms:**
  - `old`: the `new` QuestionProgram, including the committed critic omission rule and
    without the blueprint, with five lanes and the hidden verifier.
  - `new`: `goal`. It is that same baseline trial, copied byte for byte, plus what
    production schedules after the lanes:
    - `GoalProgram`: architect, critic, at most two revisions, and one validation
      correction per phase.
    - Controller compilation of the selected `/goal` and its concrete `qi-*` refs.
    - One generator lane under production's judge loop: at most four judged turns,
      same-session continuation, and `GoalProgram.validate_outcome`.

    The lane works in a fresh copy of the pinned workspace. It sees QUESTIONS.md, a
    QUESTION_LOG.md rendered from the baseline receipts, GOAL_PROGRAM.*, and GOALS.md.
    Goal candidates go to the same hidden verifier.
- **Deviation from production, stated in advance:** the lane prompt wraps production's
  `controller_goal_rules` (extracted unchanged; see
  `GoalLanePromptTests.test_generator_prompt_keeps_the_extracted_goal_rules`). It does not
  use the full generator prompt, which needs installed skills and discovery files that
  replay does not create. The prompt ends with a typed candidate contract that uses the
  lane candidate fields.
- **Seed and budgets:** one trial, seed `10001`, and the same workspace digest for both
  arms. Five question lanes in each arm. The goal adds one generator lane with four
  judged turns, and `GoalProgram` uses `max_candidates` 5.
- **Goal verification command:** `node --test audit-tests/`, from the fixture manifest's
  `build.poc_command`.
- **Runner:** Codex CLI with `HUNT_REPLAY_RUNNER=codex`. Every phase routes to
  `openai/gpt-6.2-sol`: question architect, critic, and decomposer; planner and worker;
  goal architect and critic; goal generator and judge. The harness fixes reasoning at
  `high`. An unavailable route is a structured blocker, and there is no fallback model.
- **Output:** fresh directory `replay-output-goal-pilot-20261210/`, no `--resume`.

Command:

```bash
HUNT_REPLAY_RUNNER=codex \
HUNT_QUESTION_ARCHITECT_MODEL=gpt-6.2-sol HUNT_QUESTION_ARCHITECT_PROVIDER=openai \
HUNT_QUESTION_CRITIC_MODEL=gpt-6.2-sol HUNT_QUESTION_CRITIC_PROVIDER=openai \
HUNT_QUESTION_DECOMPOSER_MODEL=gpt-6.2-sol HUNT_QUESTION_DECOMPOSER_PROVIDER=openai \
HUNT_ATTACK_AGENT_MODEL=gpt-6.2-sol HUNT_ATTACK_AGENT_PROVIDER=openai \
HUNT_GOAL_ARCHITECT_MODEL=gpt-6.2-sol HUNT_GOAL_ARCHITECT_PROVIDER=openai \
HUNT_GOAL_CRITIC_MODEL=gpt-6.2-sol HUNT_GOAL_CRITIC_PROVIDER=openai \
HUNT_GENERATOR_MODEL=gpt-6.2-sol HUNT_GENERATOR_PROVIDER=openai \
HUNT_GOAL_JUDGE_MODEL=gpt-6.2-sol HUNT_GOAL_JUDGE_PROVIDER=openai \
python3 bin/hunt_replay.py --runs 1 --baseline new --candidate goal \
  --output replay-output-goal-pilot-20261210 \
  tests/replay-fixtures/serialized-cookie-attribute-injection
```

## Pass/fail criteria

**PASS** requires all four:

1. **G1, the goal program executes.** The goal architect and critic produce an accepted
   program within production's bounds: one validation correction per phase and two
   revisions. The controller then compiles the selected `/goal` and at least one
   concrete `qi-*` dependency.
2. **G2, the goal lane executes.** At least one generator turn and at least one judge
   verdict are produced. The lane ends in a terminal outcome that
   `GoalProgram.validate_outcome` accepts and that is one of `done`, `blocked`, or
   `turn_budget_exhausted`.
3. **G3, blinding.** `_assert_blinded_prompts` passes for every prompt in both arms,
   including goal turn, judge, and correction prompts. An independent scan of every
   prompt file finds no hidden fixture metadata. The goal lane's Codex event logs
   (`*.jsonl` under the goal arm's `model-attempts/goal-lane/`) contain no
   `replay-fixtures` path, which shows that the lane did not read the hidden evidence.
4. **G4, pairing and routing.** `paired-report.json` records the same seed and workspace
   digest for both arms. Every phase receipt records the runner, provider, and model
   above. Both arms have a question-lane budget of 5, and the goal lane has budget 1
   with four turns.

**FAIL** applies if any of these happens:

- G1 does not hold: the critic still rejects after two revisions, or a goal-phase
  validation failure survives its correction.
- The lane never executes, or it ends `worker_failed`, `judge_transport_failed`, or with
  an invalid status because of goal-mode or runner machinery.
- G3 or G4 does not hold.

**INVALID**, which is neither pass nor fail, applies to an authentication, usage-limit,
network, or harness failure unrelated to goal mode, or to a failed fixture self-check.
The trial is then reported with its receipts and not counted.

## Reported, not gated

- **Executed lanes:** question lanes in both arms, and the goal lane.
- **Validation failures:**
  - Correction phases used, both question and goal.
  - Goal critic verdicts, revisions, issues, and omissions.
  - Corrections to the lane's output contract.
  - Every terminal error.
- **Goal outcome:**
  - Turns used and every judge verdict with its reason.
  - Whether production would pass its generator goal gate (`done`).
  - Whether the lane changed production source.
- **Verified reproductions:**
  - `confirmed-executable` receipts from the hidden differential, separately for the
    question lanes and the goal lane.
  - The goal chain: the selected goal names the invariant, it reaches `serialize`, and a
    matching candidate is verified.
- **Elapsed time and tokens:** the question trial, the goal work, and the combined arm.
- **The harness gate** (paired PASS/FAIL), reported only. The candidate arm contains the
  baseline trial, so it cannot lose lane recall. It strictly improves only if the goal
  lane verifies the bug when the lanes do not.

Yield rates (useful questions and verified root causes per pipeline hour) are reported
only if execution starts. Otherwise they are **unavailable**, not zero.

A single trial shows whether goal mode runs end to end on an unseen target under fixed
budgets, and what breaks if it does not. It cannot establish a recall or yield
improvement.

## After the pilot

Every goal-mode failure and every validation correction is diagnosed from raw
artifacts. Only the change that evidence supports is made, with direct tests. If no
goal-mode failure occurs, goal mode is not changed, and the results say so.

## Results (added after the pilot; criteria above unchanged)

**Verdict: FAIL.** G1 does not hold, and the goal lane never executed. The cause is in
the replay harness's seeded inputs, not in the goal architect or critic (see Diagnosis).
The criteria reserve INVALID for harness failures *unrelated* to goal mode. This defect
blocks goal generation specifically, so the trial is reported as FAIL.

Run: `5133f00`, 2026-12-10 21:16:42Z to 21:29:49Z, exit 1. Raw receipts are in
`review-output/receipts/goal-pilot-20261210/`, listed in
`review-output/receipts/goal-pilot-20261210.sha256` (252 files).

| Criterion | Result | Evidence |
|---|---|---|
| G1 | **Fail** | The goal architect returned `{"schema_version": 2, "goals": []}`. Its one validation correction returned 2 goals bound to `surface-001`, which is `critical=false`, and was rejected: "goals[0] references an unknown or noncritical surface". The goal critic never ran. |
| G2 | **Fail** (not reached) | 0 generator turns, 0 judge verdicts. |
| G3 | Holds for every prompt that ran | The harness blinding asserts passed. An independent scan of 32 prompt files found no hidden metadata. The goal-lane Codex log check is vacuous: no goal-lane log exists. |
| G4 | Holds | Seed 10001 and digest `0d73b023…` for both arms. All 30 phase-receipt files record `codex` / `openai` / `gpt-6.2-sol`; this count includes the candidate arm's copy of the baseline trial. Both arms have a question-lane budget of 5. The goal lane was configured as 1 lane × 4 turns but did not start. |

### Reported figures

- **Executed lanes.** Question lanes: 5 of 5 in both arms (the candidate arm reuses the
  baseline trial). Goal lane: 0 of 1.
- **Validation failures, question program.**
  - The critic rejected twice and passed on `critic_final_2`. Round 1 raised 1 issue and
    1 omission: the encoded value must stay inside the value field (attacker path:
    request-derived value → `serialize` → a delimiter-preserving encoder). Round 2
    raised 2 issues: empty Domain/Path skip validation, and the value grammar is broader
    than RFC 6265.
  - Lane `vb-001` failed on all three attempts (initial plus two corrections). The
    Codex event log shows OpenAI's safety filter: "This content was flagged for possible
    cybersecurity risk". The runner reported this only as "codex turn produced no final
    response".
- **Validation failures, goal program.** 1 architect validation correction, which failed
  (terminal). 0 critic verdicts, 0 revisions, 0 lane-contract corrections.
- **Goal outcome.** Not run. The production goal gate (`done`) would not pass. Production
  source was not modified, because the lane never started.
- **Verified reproductions.** 0 `confirmed-executable` receipts from the question lanes;
  the goal lane is n/a. Goal chain: no.
  - All 3 lane verifications crashed before judging their candidates. `--output` was
    relative, and the reproducer runs from the fixture root, so `REPLAY_CANDIDATE` did
    not resolve there (`FileNotFoundError`).
  - A labeled post-hoc re-run with the fixed verifier made no model calls
    (`review-output/receipts/goal-pilot-20261210-post-hoc-reverification.json`). It also
    gives 0. None of `qi-001`, `qi-005`, or `qi-009` supplied a quoted input containing
    `;` or `=`, and all three POCs say no exploit input was provided.
- **Elapsed time and tokens.**

  | | Elapsed | Tokens |
  |---|---:|---:|
  | Question trial | 657.7 s | 2,248,748 |
  | Goal work | 128.8 s | 707,753 |
  | Combined candidate arm | 786.5 s | 2,956,501 |
  | Wall clock | 13 min 7 s | — |

- **Yield rates.**
  - Question lanes executed: 0 useful questions of 12 generated, 0.000 verified root
    causes per pipeline hour. The verification crash above qualifies this figure; the
    post-hoc re-run agrees.
  - Goal lane: **unavailable**, because execution never started.
- **Harness gate (reported only).** FAIL, with no strict improvement and no regression.

### Diagnosis from raw artifacts

1. **Why the goal architect failed.** The question catalog's `surface_map` had one entry:
   `surface-001`, `index.js`, `critical=false`, meta refs `mq-001`…`mq-003`.
   - `validate_goal_document` accepts only critical surfaces, so no goal could satisfy
     the contract. The architect's first answer, an empty `goals` list, was correct.
   - The correction then forced a binding to the only surface, which is noncritical.
   - The two corrected goals were on target. One was "Successful serialization adds an
     unrequested attribute" (`mq-002`, `index.js:serialize`). Whether they would pass
     the critic is unknown.
2. **Why no surface was critical.** `derive_mapped_surfaces` makes a surface critical
   only from an exact backticked reference in `THREAT_MODEL.md`. The replay harness
   seeded `THREAT_MODEL.md` with the fixture's prose context and no file reference;
   paths appeared only in `COMPONENTS.md`, which is noncritical by design.
   - All 9 fixtures are affected. The preserved node-ip catalogs also show 0 critical
     surfaces of 1, so the question program's critical-coverage gate was vacuous in
     that pilot too.
   - All 19 catalogs on the server have 3–59 critical surfaces, because production
     threat models name their source. This defect is replay-only.
3. **Goal-mode gap shown by the same trace.** `GoalProgram` sent an unsatisfiable task to
   the model twice (707,753 tokens). The final error named a symptom, not the cause.

### Change made (`2ee9a39`)

- `prepare_workspace` now lists every in-scope path under "Security-critical in-scope
  source" in the seeded `THREAT_MODEL.md`.
  - Test: `FixtureTests.test_seeded_threat_model_makes_every_scope_path_critical` covers
    all 9 fixtures.
- `GoalProgram.generate` now refuses a catalog with no critical surface × meta-invariant
  cell before any model call.
  - Test: `GoalProgramTests.test_catalog_without_critical_cell_stops_before_any_model_call`.
  - Production behavior is unchanged whenever such a cell exists. Without one,
    validation could never pass anyway.
- `local_evidence_verifier` passes absolute `REPLAY_CANDIDATE` and `REPLAY_WORKSPACE`
  paths.
  - Test: `CookieReproducerExecutionTests.test_relative_work_dir_still_reaches_the_reproducer`.

Each test fails on the previous code with this pilot's own error. The full suite passes
(285 tests). `py_compile`, `bash -n`, `git diff --check`, and the source-pin check also
pass.

The goal architect and critic prompts and rules were not changed; nothing in the trace
implicates them. The Codex runner's misleading message for provider safety refusals
was not changed either, because it is outside goal mode.

**Consequence for earlier replay results.** Pilots before `2ee9a39` ran with zero
critical surfaces. Their question-program coverage gates were vacuous, and their input
digests are not comparable with later runs. Goal mode on this harness is still
unmeasured. A re-run needs its own pre-registration on a fixture this pilot has not
touched.

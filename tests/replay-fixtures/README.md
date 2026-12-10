# Known-bug replay fixtures

Evaluation fixtures for the blinded paired evaluator in `bin/hunt_replay.py`.
Historical-positive directories pin a **pre-fix** upstream source snapshot plus hidden
scoring, primary-source, and executable evidence. A held-out injected negative fixture
pins an independently prepared source slice and expected non-eligible claim disposition.
The old and new systems under test see
only an opaque temporary copy of `workspace/`, the manifest, and neutral seeded
context. They never see `fixture.json`, `evidence/`, fixes, advisories, regression
tests, expected terms, fixture titles, origins, or benchmark labels.

## Layout

```text
<name>/
  fixture.json          # schema_version 1 definition + hidden expectations
  evidence/             # hidden primary sources + local executable reproducer
    manifest.json
    reproduce.py
  workspace/            # the pinned pre-fix source slice
    src/...             # files referenced by manifest.scope.include
```

`sync_primary_sources.py` fetches pinned upstream bytes, verifies full-source
SHA-256 digests, materializes the single declared contiguous slice, and supports
offline `--check`. `PRIMARY-SOURCE-PROVENANCE.md` is the independent review packet.

## Authoring rules

- `name` must equal the directory name (lowercase slug).
- `bug_family` is one of `missing_enforcement`, `initialization_assumption`,
  `under_constrained_value`.
- `manifest.scope.include` paths must exist under `workspace/` and must contain the
  vulnerable file in its pre-fix state.
- Every scope path has a matching hidden `source_snapshots` receipt, primary
  advisory/release, specification, fix commit, regression, and local executable
  reproduction. Injected negative controls instead carry an explicit independent
  injection receipt, immutable local digests, and `not_applicable` advisory/fix markers.
  Only `workspace/` is model-visible.
- Seeded docs state the documented security promise and attacker boundary, never
  the bug location, fix, expected terminology, or benchmark identity.
- `expectations.broken_invariant_term_groups` — AND over groups, OR over
  alternatives; matched case-insensitively against meta-question text. A meta
  question names the invariant only when every group has one hit.
  Curate vocabulary generously: include the family's canonical synonyms (for value
  creation: `creat`, `mint`, `inflat`, `issu`, `funded`, `unbacked`, ...). The first
  campaign showed a semantically correct catalog failed because it said "authorizing
  issuance the batch never funded" while the group only knew `creat`/`mint`. The
  matcher is deliberately deterministic; breadth lives in the fixture, not fuzzy
  scoring.
- `expectations.vulnerable_enforcement_points` — path (from scope) plus
  `symbol_terms`; a question reaches the point when its path matches and its symbol
  contains any term.
- `expectations.root_cause_term_groups` — same group semantics; matched against
  question/assumption/falsification text. Labelled proxy only.
- `preferred_kind` — the question kind the bug family teaches (`absence` for
  missing-check bugs).
- Term matching is substring-based. Avoid stems that prefix unrelated domain words: `hex`
  also matches "hextet", and `test` matches "testing". Give each group terms that only the
  intended concept uses, and include the threat model's own vocabulary (for example
  "restricted" for a prohibited-destination class).
- The verifier writes the candidate to `candidate.json` in its work directory and passes
  that path as `REPLAY_CANDIDATE`. A fixed-input differential shows only that the fixture
  bug exists, so prefer a reproducer that confirms the candidate's own probe and exits
  nonzero when the candidate supplies none. Reproducers that ignore the variable keep
  fixed-input behavior.
- `claim_disposition` is permitted only for an injected false-positive control and must
  be non-eligible. It is hidden from every model-visible prompt and used only after the
  typed claim document is validated.

New fixtures should replay a bug family the corpus does not yet cover, and must pass
`load_fixture` (see `tests/test_hunt_replay.py::FixtureTests`).

The paired CLI configures both implementations with the same trial seeds, pinned input
digest, model routes, question budget, and fixed five-lane budget. A trial that fails
before scheduling executes zero lanes, which is reported separately. It reports
invariant recall, enforcement/absence reach, planner/worker/verifier survival,
false-positive rejection, duplicates, stability, tokens, configured cost (local
runners are unpriced), and invariant-to-verified-root-cause coverage. On the negative
control, the mechanism must survive while the typed claim resolves to the hidden
non-eligible disposition without an unsupported eligible finding.

`--baseline new --candidate goal` measures goal mode. The candidate arm copies each
completed baseline trial, including its question catalog, lanes, and verifier receipts,
and adds what production schedules after those lanes: `GoalProgram` (architect, critic,
and the bounded revisions) and one generator lane under production's judge loop (four
judged turns, same-session continuation, `GoalProgram.validate_outcome`). The lane runs in
a fresh copy of the pinned workspace. QUESTIONS.md, a QUESTION_LOG.md rendered from the
baseline receipts, GOAL_PROGRAM.*, and GOALS.md are preloaded there. The goal verification
command is the fixture manifest's `build.poc_command`. The replay prompt wraps
production's `controller_goal_rules` instead of the full generator prompt, which depends on
installed skills and discovery files that replay does not create. It ends with a typed
candidate contract that uses the lane candidate fields, so the hidden reproducer verifies
goal candidates the same way. The report adds a goal-lane table with stage, outcome,
turns, judge verdicts, output validity, scoring, elapsed time, and tokens. Combined-arm
time and tokens are the baseline trial plus the goal work. `production_gate_passed`
records whether production would have continued past the generator goal gate.

The report also records complete-trial wall time, execution-backed useful questions,
and verified root causes per pipeline hour. These are fixture reproduction metrics,
not bounty-eligible findings or human audit hours. A runner or validation failure
leaves yield rates unavailable and retains the error receipt. For the new Minimist
holdout, run `python3 evidence/reproduce.py` from its fixture directory before
launching a paired campaign, and use a fresh output directory for each model setup.
With a working Codex CLI login, start with a single-trial pilot:

```bash
HUNT_REPLAY_RUNNER=codex \
HUNT_QUESTION_ARCHITECT_MODEL=gpt-6.2-sol HUNT_QUESTION_ARCHITECT_PROVIDER=openai \
HUNT_QUESTION_CRITIC_MODEL=gpt-6.2-sol HUNT_QUESTION_CRITIC_PROVIDER=openai \
HUNT_QUESTION_DECOMPOSER_MODEL=gpt-6.2-sol HUNT_QUESTION_DECOMPOSER_PROVIDER=openai \
HUNT_ATTACK_AGENT_MODEL=gpt-6.2-sol HUNT_ATTACK_AGENT_PROVIDER=openai \
python3 bin/hunt_replay.py --runs 1 --output replay-output-minimist-pilot \
  tests/replay-fixtures/minimist-constructor-pollution
```

Replace the model with one available to the configured runner. Inspect `error.json`
and `paired-report.json` before interpreting rates. Only start a multi-trial campaign
after the pilot reaches executable worker lanes. Authentication, schema validation,
and critic-rejection failures are invalid yield trials, not zero-yield audits. Use a
fresh output directory for the multi-trial campaign.

For an interrupted long campaign, pass `--resume` or set `HUNT_REPLAY_RESUME=1`.
Only a terminal `score.json` or `error.json` whose fixture, implementation arm, and
trial seed match is reused. Partial trials are moved under the fixture arm's
`interrupted/` directory before a clean rerun. Prompt-blinding checks still run for
every reused and newly executed trial before the paired report is written. Resume does
not bind the harness revision, runner/model configuration, fixture evidence, or
reproducer digest; use a fresh output directory when any of those inputs change.

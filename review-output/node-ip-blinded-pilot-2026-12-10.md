# node-ip blinded paired pilot, 2026-12-10

## Status

**Pre-registered at `ababed3` (pushed before any pilot model call); run completed
2026-12-10, 20:03:00Z to 20:21:35Z.** The rule, prompt, harness, fixture, and criteria were
unchanged between that commit and the run. Results are below; the criteria are not edited.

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

Before the run, the hidden differential passed locally with
`python3 evidence/reproduce.py`. The pre-fix module classified `0x7f.1` and `0177.0.0.1`
as public, and the fixed module and the canonical controls did not.

### Verdict

**Pre-registered criteria: PASS.**

- **P1 holds.** The `new` arm's critic accepted the architect document on its first review
  (`verdict=pass`, no issues, no omissions, zero revisions). The architect, critic, and
  decomposer outputs each validated on the first attempt, and all five worker lanes
  executed.
- **P2 holds.** The harness blinding assertions passed for all 26 prompt files, since the
  paired report is written only after they pass. An independent scan of the same prompts
  found none of the hidden title, origin, bug family, advisory, fix commit, CVE or GHSA
  identifiers, evidence file names, or scoring keys.
- **P3 holds.** Both arms used trial seed `10001` and workspace digest
  `ec3e23a04a3e338036128d304235a85ba4c18bd716b48eafd01d22c7eb4c48fa`. Their lane budgets
  were `[5]` and `[5]` (`lane_count_equal=true`). Every phase receipt in both arms resolves
  to runner `codex`, provider `openai`, model `gpt-6.2-sol`.

**Harness paired gate: FAIL.** It reports regressions in `worker_root_cause_rederivation`
and `verifier_survival` (old 1.0, new 0.0) and no strict improvement in
`invariant_to_verified_root_cause` (both 0.0). The scorer audit below shows that this gate
result rests on scoring defects in the new fixture.

### Measures

| Measure | Legacy (`old`) | New question program (`new`) |
|---|---:|---:|
| Executed worker lanes | 5 of 5 | 5 of 5 |
| Lanes that returned a valid worker result | 3 | 4 |
| Terminal lane failures | 2: one worker validation (a `falsified` receipt lacked its required examination point after two corrections); one Codex "turn produced no final response" | 1: Codex "turn produced no final response" after two corrections |
| Question-phase validation failures | 0 | 0 (architect, critic, decomposer) |
| Critic revisions and final omissions | n/a | 0 revisions; no omissions |
| Rejected worker outputs (bounded corrections) | 8 | 3 |
| Worker candidates | 5 | 3 |
| Hidden-differential receipts | 4 `confirmed-executable`, 1 skipped (enforcement point not covered) | 3 `confirmed-executable` |
| Harness-scored verified root causes | 1 (see audit: proxy false positive) | 0 |
| Generated catalog questions | 12 | 9 (2 meta invariants) |
| Trial elapsed time | 620.9 s | 493.6 s |
| Total tokens, summed from available usage receipts | 1,856,920 (7 of 13 attempts have a receipt) | 1,522,758 (7 of 11 attempts have a receipt) |
| Useful-question rate (harness) | 0.083 | 0.000 |
| Verified root causes per pipeline hour (harness) | 5.80 | 0.00 |

The token totals are lower bounds, because Codex usage receipts are best-effort and some
attempts have none. The `new` arm's receipted tokens break down as:

- architect: 210,214;
- critic: 211,549;
- decomposer: 215,800;
- workers: 885,195.

For comparison, the Minimist `new` arm spent 1,005,993 tokens and 958.5 s in question
generation and then ended with no lane.

### Scorer audit (post hoc; scoring not changed)

1. **The invariant term groups missed the correct invariant.** The `new` arm's `mq-001`
   asks whether the library can classify a destination as public under one spelling while
   recognizing an equivalent spelling as restricted. That is the fixture's broken
   invariant. The first hidden term group lacks "restrict", so the matcher credited
   `mq-002` (canonically written addresses) instead. The chain was then scored only through
   `mq-002`'s eligible question `qi-005`. Its lane (`vb-001`) ended in the Codex runner
   failure. This produced the `new` arm's zeros for re-derivation and verifier survival.
2. **The root-cause term groups are too broad.** The `old` arm's one credited root cause
   is "IPv6 link-local check covers only part of the prohibited prefix". The pre-fix
   module tests `fe80::/10` as the literal `fe80:`, which is a real defect but a different
   one from the fixture's. It matched through "hextet" (`hex`), "textual", and "testing".
   The `old` arm's verified root cause is therefore a proxy false positive.
3. **The hidden differential does not check the candidate's claim.** It probes fixed
   inputs whenever a candidate cites `isPrivate`, `isPublic`, or `isLoopback`. A
   `confirmed-executable` receipt confirms that the fixture bug exists in the pinned
   module, not that the candidate described it.

Both arms nonetheless produced candidates that name the fixture's root cause: the public
verdict is the negation of text-pattern misses, with no parse to a canonical address
identity. These are:

- `old`, `ef-001`/`qi-001`: "Public decision does not require a recognized address";
- `new`, `bs-001`/`qi-004`: "Public verdict can depend on the spelling of a restricted
  IPv4 destination";
- `new`, `ef-001`/`qi-001`: "Public verdict does not require a validated destination
  identity".

This is a manual reading, not a pre-registered measure.

### Interpretation

- **Shown:** with the omission rule, the new question program reached execution on an
  unseen non-EVM target. Its critic accepted on the first review, and its question phases
  cost 637,563 receipted tokens. The Minimist run ended before any lane after six
  revisions.
- **Not shown: that the rule caused this.** The critic emitted no omission, so the new
  validator path was not exercised in the live run, and no arm ran without the rule on
  this fixture. The target may simply have been easier for the critic.
- **Not shown: yield.** The yield comparison is not meaningful, because the scorer
  defects above credit the wrong candidate in one arm and the wrong invariant in the
  other. With one trial, rates cannot show an improvement in any case.
- **Fixture exposure:** this fixture is no longer unseen.

### Next steps

- Fix the three scoring defects in a separate, pre-registered change before this fixture
  is used again:
  - add "restrict" to the first invariant group;
  - narrow the root-cause groups to non-canonical IPv4 notation;
  - make verification require the candidate's own probe or claim terms.
- Run the next pilot on another unseen fixture with a no-rule control arm, so the rule's
  effect can be separated from target difficulty.

Raw receipts are preserved byte for byte in `review-output/receipts/node-ip-pilot-20261210/`
(187 files, including the run log and every reproduction log), with SHA-256 digests in
`review-output/receipts/node-ip-pilot-20261210.sha256`.

# Minimist blinded paired pilot, 2026-12-10

## Setup

- Branch base: `feature/non-evm-question-benchmark` at `007b677`.
- Fixture: held-out `minimist-constructor-pollution`, pinned Minimist 1.2.5 source.
- Both arms: trial seed `10001`, identical workspace digest `b7e33846c4a322fa501c1abc4a8cceaa252892187b01efc50d90470e7eed6df8`, fixed five-lane budget.
- Runner: authenticated Codex CLI; architect, critic, decomposer, planner, and worker routed to `openai/gpt-6.2-sol` with high reasoning. The previously documented `gpt-5.2` route was unsupported for this account, so the example now uses the tested route.
- Hidden fixture evidence was unavailable to model prompts. It was not executed in these trials because neither arm reached a worker lane.

## Result

| Measure | Legacy | New question program |
|---|---:|---:|
| Trial elapsed time | 131.2 s | 958.5 s |
| Total tokens | 48,887 | 1,005,993 |
| Executed worker lanes | 0 of 5 | 0 of 5 |
| Generated catalog questions | 0 | 0 |
| Verified root causes | 0 | 0 |

The legacy arm failed catalog validation because `legacy.questions[4]` named an unresolved enforcement point. The new arm produced a structurally valid architect document, but its independent critic rejected the sixth revision. The final critique demanded separate invariants for alias equality, positional unknown-option admission, and complete option-value extraction. Its last architect document already contained a source-grounded shared-state write invariant, but the rejection stopped the decomposer and all worker lanes.

The paired report is **FAIL** under its configured gates. Execution-backed useful-question rate and verified root causes per pipeline hour are **unavailable**, because both trials ended in validation or critic errors before any lane ran. The zero verified count is not evidence that either questionnaire missed the known bug in an executed audit. The 1.0 million-token cost of the new arm is evidence of an unbounded-in-practice critique burden within its six-revision limit.

## Next experiment

Tighten the critic's omission rule around a concrete attacker-driven failure of the mapped security contract. A branch-specific API behavior should not become an omitted *security* invariant solely because source can answer it. Keep the critic independent and retain hard rejection for actual fatal omissions. Then run one pilot on a **different, still unseen** non-EVM fixture before running three repeats, so the observed Minimist critique does not become the test set for the change. Preserve runner errors and costs in the comparison.

Raw local artifacts (ignored by Git): `replay-output-minimist-pilot-20261210/paired-report.json` and each arm's `run-01/error.json`.

## Verification

The Minimist differential reproducer passed: the vulnerable snapshot changed `Function.prototype`, while the fixed and ordinary controls did not. Primary-source digest checks and `git diff --check` passed. The focused replay/question test run passed 111 of 112 tests; the existing injected Solidity false-positive test requires `solc`, which is unavailable in this environment.

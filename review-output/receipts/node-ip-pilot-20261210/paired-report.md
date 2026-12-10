# Blinded paired replay report

Each paired invocation configured both arms with the same workspace digest, trial seed, model routes, question budget, and fixed five-lane budget. Trials that failed before scheduling executed zero lanes; executed counts are reported separately. Hidden evidence was executed only after worker output.

| Fixture | Held out | Old invariant→verified | New invariant→verified | Old FP rejection | New FP rejection | Old lane budget | New lane budget | Old executed | New executed |
|---|---:|---:|---:|---:|---:|---|---|---|---|
| noncanonical-loopback-classification | yes | 0.00 | 0.00 | n/a | n/a | [5] | [5] | [5] | [5] |

| Metric | Old | New |
|---|---:|---:|
| meta_invariant_recall | 1.000 | 1.000 |
| enforcement_point_reach | 1.000 | 1.000 |
| absence_question_reach | 0.000 | 1.000 |
| planner_selection | 1.000 | 1.000 |
| worker_root_cause_rederivation | 1.000 | 0.000 |
| verifier_survival | 1.000 | 0.000 |
| invariant_to_verified_root_cause | 0.000 | 0.000 |
| false_positive_rejection | n/a | n/a |
| duplicate_rate | 0.000 | 0.000 |
| stability | 1.000 | 1.000 |
| elapsed_seconds | 620.9 | 493.6 |
| generated_questions | 12 | 9 |
| execution_backed_useful_questions | 1 | 0 |
| useful_question_rate | 0.083 | 0.000 |
| verified_root_causes_per_pipeline_hour | 5.798 | 0.000 |
| total_tokens | 1856920 | 1522758 |
| estimated_cost_usd (0 means unpriced for local runners) | 0.000000 | 0.000000 |

Result: **FAIL**
Strict improvements: none
Invariant→verified strict improvements: none
False-positive strict improvements: none
Regressions under configured gates: noncanonical-loopback-classification:verifier_survival, noncanonical-loopback-classification:worker_root_cause_rederivation
PASS requires no configured regression, at least one invariant-to-verified-root-cause strict improvement, and—when a negative fixture is present—at least one false-positive rejection strict improvement. Descriptive stability is not a gate.
The old arm reproduces legacy schema behavior and cannot earn absence-kind credit, so this is a capability comparison rather than a feature-neutral model-quality benchmark.
Elapsed time is measured across each full trial, including failed trials. A useful question must lead to an execution-backed reproduction with matching root-cause and invariant evidence. The per-hour denominator is pipeline wall time, not human audit time; verified root causes are fixture reproductions, not bounty-eligible findings.
Yield rates are unavailable when a trial has a runner or validation error; the raw elapsed time and failure receipt remain visible.

# B612 AI bug-hunting workflow: primary-source research

## Scope and evidence posture

This note investigates B612 Security's 9 December 2026 post,
[`2130637101859553298`](https://x.com/b612security/status/2130637101859553298),
as a lead only. The status contains only a shortened link. X resolves it to the
article [“The AI Workflow Behind a $1,000,000 Bug (w/ Vivek)”](https://x.com/b612security/article/2130637101859553298),
whose internal article identifier is `2130637094641102848`. The article's
[workflow image](https://pbs.twimg.com/media/HZGLJLnbIAAdBoq.png) is also hosted
by X. All three are useful records of what B612 and Vivek say, but none is
independent proof of an undisclosed vulnerability.

Sources were checked on 2026-12-10. “Corroborated” below means that a source
which owns the relevant data supports the claim. “Self-attested” means that
Vivek or his employer states it, but the affected program, report, payout, or
source change is not public enough to re-derive. Marketing pages are identified
as such rather than treated as independent confirmation.

## What the article actually describes

The article and its diagram describe this loop:

1. Copy the program rules into the working context and run Codex and Claude
   Code on one program.
2. Select one asset—described as the asset with the most money or the largest
   attack surface—and give a broad “find all bugs” objective for that asset.
3. Use `/goal` to persist on the objective, then ask follow-up questions about
   interesting leads, one issue at a time.
4. Triage with a PoC and source history. The four quoted false-positive
   constraints are: “Without a PoC, do not report anything”; “Don't use mocks
   in PoC”; “Never look at a function in isolation but at its interaction in
   the entire protocol”; and “Check the history to know whether this is a known
   issue or intended design.”
5. Submit a valid issue; otherwise repeat, reportedly four or five clean
   rounds, and eventually switch programs. A more complex $250,000 issue is
   said to have taken more than ten rounds.

The key qualification is in the article itself: for the alleged $1 million
finding, “The exact prompt was different, but the logic was the same.” The
published four constraints are therefore not a recoverable copy of the exact
prompt that produced the headline report.

## Claim-by-claim source trace

| Article claim | Primary-source trace | Assessment |
|---|---|---|
| Vivek was second on Immunefi's 2026 leaderboard and earned more than $1.4 million in 2026. | Immunefi's live [leaderboard](https://immunefi.com/leaderboard/) contained a `year-2026` snapshot updated `2026-12-10T00:01:45.944Z`: `ranking: 2`, `username: "vivekd"`, `reportsCount: 29`, `totalEarnings: 1409947.906242375`. | Corroborated as an annual aggregate. |
| The X identity is the same researcher represented by `vivekd`. | The B612 article links Vivek to [`@0xvivekd`](https://x.com/0xvivekd). His profile says “#22 Immunefi”; Immunefi's `all_time` snapshot, updated `2026-12-10T00:02:04.975Z`, likewise lists `vivekd` at rank 22 with 43 reports and `1418945.839351978` total earnings. | Strong identity corroboration, although X and Immunefi do not publish a cryptographic account binding. |
| One report paid $1,000,000 and protected $400 million. | Vivek repeats this in his own [status](https://x.com/0xvivekd/status/2130670317483995271): “a $1,000,000 payout protecting $400M at risk.” The Immunefi annual aggregate makes the payout plausible but does not expose individual payout rows. No named program, official advisory, public report, payout record, or source commit was found. | Self-attested; the individual payout, amount at risk, affected target, and impact are not independently re-derivable. |
| Since September 2025 he reported 45 valid bugs in 35 protocols, 16 Critical or High. | The same Vivek status self-reports 45 valid bugs and 35 protocols. B612's official [team page](https://b612security.com/team) instead says: “Seven criticals and seven highs since late 2025,” totaling 14. Immunefi shows 43 all-time paid/credited reports, not 45, and only 29 in 2026. These scopes may differ, but neither page reconciles them. | Partly corroborated only as self/employer attribution; the counts conflict or use undocumented scopes. The article's figure of 16 is unresolved. |
| He made a $250,000 Critical in 2026. | It fits within the Immunefi aggregate, but the leaderboard has no per-report breakdown and no first-party target disclosure was found. | Self-attested and not independently attributable. |
| The workflow was inspired by Hound. | The article links the official [`scabench-org/hound`](https://github.com/scabench-org/hound) repository. At checked HEAD `83ce761952b00d9090ac0911b5e618bf3753087f`, Hound documents graph-driven analysis, evolving hypotheses, dynamic scout/strategist model selection, and planning that balances coverage with focused investigation ([README lines 41–49](https://github.com/scabench-org/hound/blob/83ce761952b00d9090ac0911b5e618bf3753087f/README.md#L41-L49)). | The referenced project and the general design are verified. Inspiration remains Vivek's firsthand account. |
| Hound itself supplies finding proof. | Hound says finalization has a reasoning model mark hypotheses `confirmed` or `rejected` ([lines 342–349](https://github.com/scabench-org/hound/blob/83ce761952b00d9090ac0911b5e618bf3753087f/README.md#L342-L349)). Its PoC workflow generates a coding-agent prompt and imports resulting files ([lines 370–382](https://github.com/scabench-org/hound/blob/83ce761952b00d9090ac0911b5e618bf3753087f/README.md#L370-L382)); that documentation does not establish deterministic exploit/control execution. | Hound is a search/planning lead, not a substitute for this repository's verifier and claim gates. |
| Source history helped distinguish intended behavior and exposed a regression behind the $1 million report. | Vivek gives a firsthand narrative: the code “was not vulnerable,” then a change “made it vulnerable.” Git's official docs establish what the cited tools can prove mechanically: [`git log`](https://git-scm.com/docs/git-log) “Shows the commit logs”; [`git blame`](https://git-scm.com/docs/git-blame) shows “what revision and author last modified each line”; [`git diff`](https://git-scm.com/docs/git-diff) shows changes between commits; and [`git show`](https://git-scm.com/docs/git-show) shows a commit's log message and textual diff. No affected repository or commits were disclosed for the $1 million case. | The history method is technically sound, but its alleged causal role in this undisclosed report cannot be re-derived. Blame identifies last modification, not design intent. |
| A history review surfaced Vivek's second accepted finding in B612's Centrifuge private bounty. | B612's official [Centrifuge case study](https://b612security.com/our-work/centrifuge-private-bug-bounty) confirms Vivek was one of 17 researchers and that the program received 21 reports with two accepted findings. It describes the two mechanisms, but does not attribute either accepted report to Vivek or publish the history analysis. | The engagement and aggregate results are corroborated; Vivek's attribution and the history-causation claim remain private. |
| LLMs still struggle with intended design, so human judgment matters most there. | This is Vivek's firsthand assessment. The Centrifuge case study separately says a coordinating auditor's prior codebase familiarity helped distinguish expected behavior from security issues, but B612 authored both sources and publishes no controlled comparison. | Reasonable operational warning, not measured evidence of model capability. |
| Two or three models on one target, `/goal`, follow-ups, repeated rounds, and the quoted constraints caused the high-value results. | The article and diagram are primary evidence that Vivek says he uses this process. No transcripts, exact prompt, model/version receipts, token logs, controlled baseline, or target source are public. The article reports monthly cost of roughly $1,200–$1,300, but no invoices or usage receipts. | Workflow testimony, not causal or reproducible efficacy evidence. |
| The personal timeline (accounting background, starting in 2024, relatives visiting during submission, chess routine) is accurate. | These are first-person biographical anecdotes; no technical primary source bears on them. | Not material to pipeline design and not independently checked. |

## What the primary technical sources support

Hound supports retaining cumulative, typed search state: its hypotheses have
status, confidence, severity, type, and exact code annotations
([README lines 291–296](https://github.com/scabench-org/hound/blob/83ce761952b00d9090ac0911b5e618bf3753087f/README.md#L291-L296)),
and sessions retain coverage, investigations, planning history, and token usage
([lines 440–451](https://github.com/scabench-org/hound/blob/83ce761952b00d9090ac0911b5e618bf3753087f/README.md#L440-L451)).
It also warns that large repositories may require selective subsystem analysis
and strongly recommends explicit file whitelists
([lines 187–191](https://github.com/scabench-org/hound/blob/83ce761952b00d9090ac0911b5e618bf3753087f/README.md#L187-L191)).
Those sources support bounded asset/surface selection and durable round state;
they do not support promoting model confidence to security evidence.

Trail of Bits' first-party description of goal-based security work independently
supports one outcome per agent, adversarial review of a goal's easy-outs, and a
fresh validation pass: [“How we use goal to find bugs in Patch the
Planet”](https://blog.trailofbits.com/2026/07/28/how-we-use-goal-to-find-bugs-in-patch-the-planet/).
It does not prove that the B612 workflow found the undisclosed report, and it
does not change the local pipeline's evidence contract.

## Baseline in this repository

The strongest parts of the reported workflow are already present, and should
not be reimplemented as weaker prompt-only rules:

- `GoalProgram` requires exactly one protected asset and one fatal outcome, and
  its compiled prompt rejects a generic audit, a second issue, and “no bugs
  found” as completion. It requires a local exploit plus a non-exploit control
  and bounded Git history inspection
  ([`bin/hunt_goals.py`](../bin/hunt_goals.py#L410-L437)).
- Source acquisition pins the commit and tree and retains bounded ancestry for
  `log`, `blame`, and diffs
  ([`bin/huntctl.py`](../bin/huntctl.py#L2580-L2617)).
- Public vulnerability history is separately typed, limited to primary HTTPS
  sources, and forbidden from asserting applicability to the pinned commit
  ([`bin/hunt_questions.py`](../bin/hunt_questions.py#L127-L182)). Independent
  absence questions remain separated from history-informed variants
  ([`bin/hunt_questions.py`](../bin/hunt_questions.py#L918-L980)).
- `ClaimProgram` already requires mechanism, attacker control, target
  equivalence, production reachability, impact, official scope, exploit PoC,
  and a distinct negative control. Model agreement cannot repair a failed or
  unknown gate ([`CLAIM-PROMOTION.md`](../CLAIM-PROMOTION.md#L40-L64)).
- The publication barrier already fails closed on mock-backed or split-flow
  PoCs, intended or ambiguous behavior, known issues, and incomplete local
  history ([`CLAIM-PROMOTION.md`](../CLAIM-PROMOTION.md#L78-L103)).

## Concrete pipeline changes supported by the evidence

1. **Make local history a controller-executed, pre-judge receipt.** The current
   source-history schema accepts `paths`, command strings, commit IDs,
   observations, and a conclusion, but it does not bind actual stdout, exit
   status, or output digests; its “bounded” check recognizes a `git log` or
   `rev-list` command without mechanically requiring a revision range,
   `--max-count`, or pathspec
   ([`bin/submission_readiness.py`](../bin/submission_readiness.py#L240-L309)).
   Add an argv-based `SOURCE_HISTORY.json` executed by the controller and bound
   to acquisition commit/tree, claim ID, repository-relative paths, exit code,
   full commit IDs, and stdout/stderr digests. Require an explicit bound and
   pathspec. Run it before expensive finding judges, then reuse the same receipt
   at submission readiness. History remains evidence about change, never proof
   of exploitability or intent.

2. **Add a typed asset-selection receipt before `GoalProgram`.** Preserve
   `asset_id`, the accepted threat-model/surface IDs, and a selection basis such
   as `value_exposure`, `attack_surface`, or explicit operator choice. Every
   value claim needs an official locator; unknown dollar exposure stays
   `unknown`. Record entry-point/surface breadth deterministically where
   possible and structured deferrals for assets not selected. This makes the
   article's useful “one asset” heuristic auditable without importing its
   unverifiable “most money” judgment.

3. **Record within-lane continuation and convergence.** Extend the existing
   bounded goal/tail-search loop with a controller-owned round receipt containing
   round number, asset/goal IDs, resolved runner/model/provider, fresh versus
   resumed context, new source evidence, hypothesis and coverage deltas,
   disposition, and stop reason. A clean round is not success; a subsequent
   round must either name new search pressure or record deterministic
   exhaustion. Keep the existing fixed lane count. The self-reported “4–5” and
   “more than 10” figures are not evidence for hardcoded defaults.

4. **Bind intended-design judgments to owned artifacts and explicit review.**
   A commit message, test, specification, release note, and scope clause are
   different evidence classes. Require exact locators/quotes and conflict
   status for each. `git blame` alone cannot establish intent. If owned sources
   conflict or are absent, keep the gate `unknown` and require human review;
   never let model consensus convert ambiguity into a pass.

5. **Retain the existing proof boundary.** Do not replace exploit/control
   execution, target equivalence, production reachability, scope, economics, or
   independent judges with “no mocks,” a Hound confidence score, or a second
   model's agreement. The local pipeline already expresses the article's four
   triage constraints more strongly and mechanically.

## Changes the evidence does not justify

- Do not use the $1 million headline as a benchmark result or causal proof; the
  target, report, source, and payout are undisclosed.
- Do not hardcode a broad “find all bugs” termination condition. It is not
  falsifiable and is weaker than this repository's fatal-invariant goals.
- Do not increase lane count or silently add Codex/Claude replicas. The article
  provides no controlled evidence for a particular model count, and repository
  policy requires explicit role/runner/model/provider receipts with no silent
  fallback.
- Do not hardcode four or five reruns, monthly spend, or program age/size as
  policy. Preserve them only as operator-configurable search-pressure leads.
- Do not use public history as a prompt leak into the independent absence lane.
  Keep history variants separate, and let current-source evidence and claim
  gates decide applicability.

## Primary-source register

- B612 lead status: https://x.com/b612security/status/2130637101859553298
- Canonical X article: https://x.com/b612security/article/2130637101859553298
- Article workflow image: https://pbs.twimg.com/media/HZGLJLnbIAAdBoq.png
- Vivek's corroborating self-report: https://x.com/0xvivekd/status/2130670317483995271
- Immunefi leaderboard: https://immunefi.com/leaderboard/
- B612 team page: https://b612security.com/team
- B612 Centrifuge case study: https://b612security.com/our-work/centrifuge-private-bug-bounty
- Hound repository at inspected commit: https://github.com/scabench-org/hound/tree/83ce761952b00d9090ac0911b5e618bf3753087f
- Git documentation: https://git-scm.com/docs/git-log,
  https://git-scm.com/docs/git-blame, https://git-scm.com/docs/git-diff,
  https://git-scm.com/docs/git-show
- Trail of Bits goal workflow: https://blog.trailofbits.com/2026/07/28/how-we-use-goal-to-find-bugs-in-patch-the-planet/

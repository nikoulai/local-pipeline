# Local Pipeline

This is a supervised source-audit pipeline, not an autonomous bounty submitter.

## Core and adapters

The installation is being split into a provider-neutral orchestration core and
explicit target adapters:

- `huntctl.py` owns authorization, scope evidence, immutable run state, locking,
  Telegram steering, goal supervision, attack-lane isolation, evidence gates,
  independent judges, prior-art lookup, and human-review handoff.
- `hunt_adapters/` owns language and toolchain facts: source suffixes, project-root
  detection, specialist skills, PoC location, dependency preparation contract,
  build commands, and deterministic verifier selection.
- `evm-foundry` is the only production-ready adapter with a built-in verifier.
  `generic-source` maps supported source suffixes and uses an explicit offline
  container verifier when configured. Legacy EVM manifests
  without an `adapter` field resolve to it for backward compatibility; new
  manifests explicitly record `"adapter": "evm-foundry"`.
- A run records the selected contract in `artifacts/adapter.json`, its mapped
  languages and project tool choices in `artifacts/tool-plan.json`, and stamps its
  adapter/verifier IDs into `artifacts/snapshot.json` and `verifier.json`.
- Unrecognized source suffixes have no inferred language tool. An unavailable
  verifier leaves evidence unverified and cannot clear the judge gate.

Inspect the installed adapters with:

```bash
huntctl adapters
```

The adapter interface and the remaining work for Rust, TypeScript, Move, Solana,
and backend targets are documented in `/srv/web3-hunter/ADAPTERS.md`.

## Safety boundary

- A run requires an operator-supplied official scope URL. Intake archives the
  page, then a bounded Claude scope resolver uses primary public evidence to
  identify exactly one in-scope EVM GitHub repository and pins its current
  commit. After checkout, a second restricted mapper connects the program's
  named contracts/components to exact tracked files in that commit. Direct
  GitHub URLs bypass web resolution and mechanically select matched source files.
- Discovery records a compact, source-linked flow map in `COMPONENTS.md` so
  auditors can follow critical paths from entry points through guards and state
  changes to external calls and sinks. The map labels inferred or unknown edges;
  later phases reopen source, and the map itself never counts as finding evidence.
- Only source-only analysis is supported. No RPC, live chain, wallet, signing,
  browser interaction, or submission is permitted.
- DeepSeek V4 Pro runs the primary threat-model, goal, and slice workflow with the
  installed x-ray, goal, Solidity, accounting, RAPTOR, and Fizz skills. The
  generator is wrapped in a bounded, controller-owned goal loop: after each turn
  a separate goal judge either marks the evidence handoff done, continues the
  same session, or stops it as blocked. The pipeline fails closed if the goal
  judge is unavailable or the bounded goal does not finish. The generator (and
  every DeepSeek worker and critic) runs through a configurable agent runner —
  `HUNT_AGENT_RUNNER` selects `opencode` (default), `claude`, or `codex`; the
  goal judge can use its own runner/model via `HUNT_GOAL_JUDGE_RUNNER`,
  `HUNT_GOAL_JUDGE_MODEL`, and `HUNT_GOAL_JUDGE_PROVIDER`.
- Daybreak Blue runs as a genuinely independent ChatGPT-authenticated Codex
  perspective, never as a label applied to DeepSeek. It reviews and extends the
  project threat model in `DAYBREAK_ATTACKS.md`, critiques the project-specific
  attack plan, and runs fresh read-only workers for every selected break-surface
  and invariant-violation lane. Those outputs remain unverified leads until the
  main generator, offline verifier, and both neutral judges re-derive them.
  Codex uses the `web3-audit-readonly` permission profile: only the active audit
  workspace is readable; `auth.json`, agent/Telegram credentials, SSH state,
  other runs, web search, command network access, and file writes are denied.
- Cloudflare's `security-audit` skill is vendored at upstream commit
  `c1c8a8c1471069fb0e188eeaff69b8e8db6564a8` and used by fresh DeepSeek V4 Pro
  critics in guidance mode. The pre-plan critic converts the concrete threat
  model into stable surface × boundary × subsystem × attack-class coverage
  units. The post-wave critic reviews every attack lane, records covered,
  blocked, and missing work, and emits bounded next goals. It does not run a
  second autonomous orchestrator and cannot confirm findings; `huntctl` still
  owns planning, PoCs, deterministic validation, judging, and reporting.
  Upstream's Node coverage/findings validator suites are retained and tested,
  and `huntctl doctor` verifies the pin and installed files.
- Planned goal runs keep the `/goal` outcome separate from search method. The
  reviewed threat model classifies the actual project (for example a lending
  market, router/migrator, vault, oracle, liquidation gate, bridge, wallet, or
  upgrade system) and selects only common bug-class priors grounded in exact
  source evidence. `huntctl` stages those hypotheses as immutable
  `audit-output/ATTACK_PROFILE.md` and applies generator-only adversarial frames:
  assert a hidden mistake for search pressure, ask for an exploit rather than an
  assessment, constrain the attacker, decompose and violate invariants, compare
  known-good semantics where applicable, and perform two tail-search passes.
  These frames are not evidence and are deliberately omitted from both
  independent finding judges.
- Before the main goal worker, three isolated question phases run: a DeepSeek Pro meta
  architect derives only survival invariants and protocol-breaking meta questions; GLM Flash
  decomposes them into a schema-v2 catalog; a fresh DeepSeek critic rejects semantic omissions,
  duplicates, generic questions, and unanswerable source references. `QuestionProgram` owns
  the shared generation, validation, scheduling, and outcome contract. A deterministic
  component/trust-boundary × meta-question matrix requires coverage or structured deferral,
  and every selected question receives an evidence receipt before balanced-mode follow-ups
  can stop. Runner/model/provider roles are configured independently with
  `HUNT_QUESTION_ARCHITECT_*`, `HUNT_QUESTION_DECOMPOSER_*`, and `HUNT_QUESTION_CRITIC_*`.
  Before the architect runs, a deterministic question blueprint (`bin/question_blueprint.py`,
  `HUNT_QUESTION_BLUEPRINT=1`) fingerprints the mapped source, selects expert domains, and
  compiles typed obligations. Each obligation must be covered, proven not applicable, or,
  for tier 2 only, deferred. The result is written to `audit-output/QUESTION_BLUEPRINT.md`.
  `audit-output/QUESTIONS.md` is the human-readable catalog; `QUESTION_LOG.md` and
  `QUESTION_LOG.jsonl` record selection, dispatch, follow-ups, and adaptive skips.
- The attack planner has an independent `HUNT_ATTACK_PLANNER_*` route. It consumes the
  completed discovery/question artifacts under a bounded read budget and does not reload
  discovery skills; inexpensive `HUNT_ATTACK_AGENT_*` worker lanes remain unchanged.
- Candidate promotion is controller-owned. `ClaimProgram` keeps a confirmed source
  mechanism separate from an exploitable, in-scope finding and validates
  `audit-output/CLAIMS.json`. Every candidate receives eight typed gates:
  mechanism, attacker control, target equivalence, production reachability, impact,
  scope, exploit PoC, and negative control. A candidate is eligible only when every
  gate passes, every declared prerequisite question has a surviving typed receipt,
  theft economics show attacker-controlled positive net and negative victim net, and the
  verifier binds distinct named exploit and control tests. Mock-only behavior,
  trusted-only configuration, missing deployment evidence, unprofitable cycles, or
  out-of-scope impact remain `defensive_hardening`, `needs_live`, or
  `insufficient_evidence`; they cannot retain bounty severity. Source-acquisition
  runs are explicitly `source_audit` and remain unrated.
- Publication is a separate, stricter barrier. `eligible_finding` means only eligible
  for human review. Every normal run writes a blocked
  `artifacts/submission-readiness.json`; `huntctl submission-check` can clear one claim
  only after a post-judging review proves an integrated real-production-path PoC,
  concrete non-intended in-scope harm, completed duplicate/known-issue research, a bounded
  local `git log`/`blame`/`diff` review of every implicated source path, and a fresh
  adversarial kill review. Security-relevant mocks, split verifier/rollup tests, directly
  bypassed causal steps, source history supporting intended behavior, unresolved or
  ambiguous history, unresolved prior-art matches, and unknown checks fail closed. Any
  nonzero submission fee also requires the user's explicit approval in that final review.
- After question execution, manifests without an operator-supplied `security_goal` use the
  optional automatic `GoalProgram` pre-stage (disable it with
  `"goal_program": {"enabled": false}`). A strong architect proposes 1–5 outcome-only
  protocol-fatal goals strictly from accepted critical surface × meta-question cells. Every
  candidate names exactly one protected asset/state/capability and binds it to a non-empty
  subset of its goal surfaces; a fresh critic rejects multi-asset goals, omissions, overlap,
  generic or source-unanswerable goals, method-prescribed goals, and lazy completion paths.
  The controller compiles copy-ready one-line `/goal` prompts that require bounded local
  source-history review, selects exactly one for the existing generator lane, and records
  every other candidate as a structured deferral. There is no human selection gate and no lane
  increase. Existing `security_goal` manifests bypass automatic generation unchanged.
  `audit-output/GOAL_PROGRAM.md`, `GOAL_PROGRAM.json`, `GOALS.md`, and `GOAL_LOG.jsonl`
  preserve candidates, the selected prompt, provenance, dispatch, and terminal outcome.
  Architect/critic roles are configurable with `HUNT_GOAL_ARCHITECT_*` and
  `HUNT_GOAL_CRITIC_*`; execution remains bounded by `goal_program.max_turns` (2–12).
- Repository acquisition retains a configurable bounded ancestry window
  (`HUNT_SOURCE_HISTORY_DEPTH`, default 64, range 2–256). Local runs retain exact local
  objects; remote runs retain commit/tree metadata and source-sized blobs up to 2 MiB. This
  makes mapped-path `git log`, `git blame`, and `git diff` evidence available without adding
  lanes or expanding the mapped audit scope.
  The vendored `hunt-questions`, `hunt-goal`, and `hunt-workflow` skills provide equivalent agent
  instructions for interactive goal mode and a live core Workflow harness. The
  Workflow path inspects the host's current schema and never assumes that a model,
  provider, retry, or artifact parameter exists.
- Question quality is measurable: `bin/hunt_replay.py` replays curated pre-fix slices with
  hidden answers and scores invariant naming, enforcement reach, and stability. Its
  `run_replay(..., full_lane=True, verification_runner=...)` API also scores planner selection,
  worker re-derivation, and execution-backed verification preservation while retaining
  per-stage failures. The paired evaluator also includes a held-out injected negative
  control and scores false-positive rejection. Its model-visible input excludes hidden
  dispositions, fixture labels, advisories, fixes, and expected terms. Replay artifacts
  stay out of production `audit-output/`.
- A fresh planner selects catalog questions into independent lanes using the immutable
  project threat model and component/function map.
  Balanced mode permits up to 20 sequential lanes; deep mode up to 64. Each
  selected external function, critical validation, module, attack surface, or
  invariant receives its own fresh initial session. Balanced mode runs up to two
  same-session follow-ups only while selected questions have missing, blocked, or surviving
  evidence receipts; deep mode always runs both bounded follow-ups. A fresh Daybreak planner independently critiques those lanes, then
  fresh Daybreak workers separately attack the selected break-surface and
  invariant lanes in three reasoning rounds. The real provider/model/program is
  recorded; DeepSeek workers are never mislabeled as Daybreak Blue. Raw biased
  prompts and transcripts remain under
  `artifacts/attack-agents/`. A fresh integration worker writes only a bounded
  `ATTACK_AGENT_HANDOFF.md`, which the main generator must re-derive from raw
  source before creating a finding or persistent PoC.
- Before the generator, the networked host fetches git submodules (HTTPS only)
  and npm dependencies (`--ignore-scripts`); common `solc` versions are baked into
  the Foundry image. This lets the air-gapped generator and verifier compile
  offline.
- The offline verifier compiles the project (`forge build`) and runs the
  generator's PoCs with `FOUNDRY_TEST=audit-tests forge test`, recording each
  PoC's pass/fail (`artifacts/poc-results.json`). A plain `forge test` would skip
  `audit-tests/`, so PoC evidence would otherwise never run.
- Before judging, a deterministic validator checks the generator's append-only
  coverage, approach, and lead ledgers plus its component map and closeout. It
  preserves `blocked`, `partial`, and uncovered work as gaps instead of negative
  results. It recomputes every claim disposition, lead binding, question
  prerequisite, scope receipt, and source citation. A malformed or unfinished
  handoff holds the automated gate.
- Two fresh Claude judges then independently check candidates against that
  evidence and return per-claim decisions for all eight gates. Model agreement
  cannot override a deterministic gate. The workflow handoff must validate and
  both judges must accept for the automated gate to pass.
- The local audit-findings MCP is queried only after judging. It supplies
  prior-art leads and cannot automatically reject or confirm a candidate.
- Solodit is queried only in the isolated post-judging prior-art stage (generic mechanism terms only; never project names, addresses, URLs, or PoC text). Disable with `HUNT_SOLODIT=0`. If it is rate-limited or unreachable, the stage degrades to the local database and tells you to search manually.
- Results stop at `ready_for_human_review` with submission blocked. A claim is never
  called ready to submit from the ordinary run output.
- Only one run may execute at a time on this 4 GB host.

## Review closeouts and saved replay results

Use the `review` commands to review local artifacts. Run names are the directory
names under `$WEB3_HUNTER_ROOT/runs`. On the server, use `huntctl` in place of
`./local-hunt`.

```bash
./local-hunt review closeouts --contains Vault
./local-hunt review preflight "$run" > "reviews/$run.json"
./local-hunt review preflight "$run" --record "reviews/$run.json"
./local-hunt review preflight "$run" --record "reviews/$run.json" --triage
./local-hunt review closeouts --records-dir reviews
./local-hunt review replay-usage path/to/saved/replay
./local-hunt review replay-compare path/to/baseline path/to/current
```

- Closeouts show the last coverage event for each cell, its line in the ledger,
  the pinned snapshot, and the saved workflow validation result. A reported
  rejection or negative result retains its evidence references. A blocked or
  partial cell retains its blocker. Missing validation appears as `null`.
  An unreadable or malformed closeout appears under `issues` and exits with
  status 2 while preserving output for the other runs.
- Create the `reviews` directory before saving a preflight template. Fill in the
  checks for documented intent, a matching known fix, configuration support,
  a matching prior report, and reachability from the weakest caller claimed in
  the finding. Version 2 templates include all five checks; existing version 1
  review records remain readable. Mark a prior report as a match only when its
  root cause and affected version align; record related work as unresolved.
  Record the role and its concrete admission conditions in the reachability
  note. A privileged-only path is not evidence
  for a lower-privilege claim.
  Use `confirmed`, `ruled_out`, or `unknown`; conclusions require a note and
  references. Prefer versioned documentation and cite the commit or release
  alongside any history reference. The record is tied to the run and its
  manifest digest. Review it again when the version, role, or configuration
  changes. These early checks keep leads provisional; the stricter claim and
  submission gates still decide eligibility.
- `--triage` reports `defer` for a confirmed intended behavior, known fix, or
  prior report, or a ruled-out supported configuration or claimed caller path.
  Unknown checks report `needs_evidence`; only a record with every check resolved
  and no blocker reports `continue_review`. Version 1 records leave the two new
  checks unknown. The closeout index includes the same advisory triage when a
  saved review is present. Triage never promotes a finding.
- The early checks adapt the cheap-first documentation and prior-work review
  in [Hunting CVEs with LLMs](https://blog.zsec.uk/hunting-cves-with-llms/),
  the low-privilege and negative-result lessons in
  [Jenny was a Friend of Mine](https://blog.zsec.uk/bullyingllms/), and the
  staged validation approach in
  [Harnessing Harnesses](https://blog.zsec.uk/harnessing-harnesses/).
- Add flow steps using `from`, `to`, `role`, `configuration`, `outcome`,
  `status`, `references`, and `receipt`. Keep the actual result in `outcome`
  and identify the specific observation within each reference.
  Use `observed_execution` with a run-relative receipt under `artifacts/`,
  `observed_source` with an exact source reference, or `inferred` or `unknown`
  where direct evidence is missing. Set `receipt` to `null` for the last three
  statuses. The command checks the record and referenced receipt file. The
  reviewer assesses what the evidence supports. Review records are advisory.
- Replay usage reads the saved `paired-report.json` and the token counters from
  its named trials. Missing receipt totals appear as `null`. Compare the saved
  receipt total with the reported total before drawing conclusions about cost.
- Replay comparison uses the `new` arm of both reports by default. Use
  `--arm old` to compare the `old` arm across reports. It requires matching
  fixture digests, trial seeds, lane budgets, and model routes recorded for
  each trial. Missing or mismatched comparison inputs produce an `issues`
  list and exit status 2. A comparable result shows the change in the reported
  false-positive rejection rate and the change in total and per-phase tokens
  when the receipts reconcile. The commands read completed artifacts locally.

## Evidence-led one-asset workflow

The goal and publication stages incorporate the defensible parts of the B612
workflow without treating its undisclosed payout or model-count claims as evidence:

- Goal documents use schema v2 and bind each candidate to exactly one protected
  asset, authoritative state, or security capability; its security property and
  asset surfaces must resolve to a non-empty subset of the accepted goal surfaces.
  Legacy schema-v1 goal documents fail closed instead of being silently reinterpreted.
- The selected goal stays on the existing single generator lane. Other accepted
  candidates are structured deferrals, and a second issue or “no bugs found” cannot
  satisfy the selected goal. The controller does not silently add model replicas or
  hardcode four or five fresh reruns.
- Goal completion requires source-backed reachability, demonstrated attacker
  preconditions and impact, an executable PoC, and a distinct non-exploit control.
  `ClaimProgram` and the offline verifier—not model agreement—decide whether those
  gates survive.
- Repository acquisition keeps a bounded history window controlled by
  `HUNT_SOURCE_HISTORY_DEPTH` (default 64; allowed range 2–256). The final source
  history review must classify the behavior as a regression, intended behavior,
  no relevant change, no prior history, or ambiguous. Intended and ambiguous
  conclusions block publication, and reviewed paths must cover the typed claim's
  actual source citations.
- Mock-only behavior, isolated-function demonstrations, trusted configuration,
  missing production reachability, unknown intent, and unprofitable economics remain
  hard blockers even if every model agrees that a source-level discrepancy exists.

The primary-source assessment, conflicting public counts, and non-adopted workflow
claims are recorded in
[`review-output/b612-ai-workflow-research.md`](review-output/b612-ai-workflow-research.md).

## Start

```bash
huntctl doctor
huntctl adapters
huntctl run 'https://OFFICIAL-BOUNTY-SCOPE-URL'
huntctl run --deep 'https://OFFICIAL-BOUNTY-SCOPE-URL'
huntctl run-local /absolute/path/to/clean-git-worktree
huntctl run-local --deep /absolute/path/to/clean-git-worktree
huntctl latest
huntctl submission-check latest /path/to/SUBMISSION_REVIEW.json
```

The default is `balanced`: at most four high-risk independent slices. `--deep`
uses RAPTOR's full component/altitude coverage; Foundry projects also get
Fizz-derived invariants. Deep mode is slower and more expensive on this 4 GB host.

`run-local` is available through the macOS `./local-hunt` wrapper. It requires the Git
worktree root, a valid committed `HEAD`, no tracked or untracked changes, and no tracked
symlink that escapes the repository. It snapshots the exact commit through local Git
transport, verifies the tree hash in the isolated run directory, redacts the original host
path from model-visible manifests, and disables public-history lookup. A tracked
`foundry.toml` near tracked Solidity selects the Foundry adapter for a
Solidity-only project; mixed projects use the generic adapter and add the
Solidity lens only for mapped Solidity. Use `--adapter` to override the default.
Repeat `--include` or `--exclude` to narrow the mapped source scope. Generic
local runs can specify an existing offline Podman image with
`--verify-image localhost/name:tag`, and a custom verification command with
`--poc-command`.

There is no separate validation command in the normal flow. Supplying the URL
records your approval for source-only testing; `huntctl` fetches and archives
it, validates it internally, and freezes the resolved repository at a full
commit. The scope page does not need to contain a GitHub link. A restricted
Claude Sonnet resolver may read the archived page and use only WebSearch and
WebFetch to connect the scoped EVM target to its official public repository.
It has a USD 1.50 budget and saves its prompt, raw response, normalized result,
evidence, confidence, and unresolved human checks in the intake directory.
It also records named scope targets such as contracts, packages, paths, and
deployed-address labels. After the pinned checkout is acquired, a separate
USD 1.50 maximum, networkless Claude mapper uses only Read, Grep, and Glob to
map those targets to the repository's tracked files. The controller rejects any
returned path that was not mechanically discovered from the approved include
and exclude patterns.

Resolution fails closed unless the model reports high confidence, cites the
supplied scope host, and maps the target to exactly one canonical GitHub
repository. Multiple in-scope repositories, address-only scopes without a
reliable source mapping, conflicting evidence, and non-EVM targets stop with an
actionable error instead of being guessed. A direct GitHub repository or commit
URL is also accepted without an LLM call, but the operator must still verify it
is covered by the governing program scope.

The `new` and `validate` commands remain available only for advanced manual
manifests.

Each run is stored under `/srv/web3-hunter/runs/`. Read, in order:

1. `artifacts/status.json`
2. `artifacts/discovery-context.json`, `artifacts/daybreak-discovery.raw.md`, and
   `artifacts/cloudflare-discovery.raw.md`
3. `artifacts/question-history.json`, `artifacts/question-catalog.json`, and
   `artifacts/question-framework/question-log.jsonl`
4. `artifacts/attack-agent-summary.json`, `artifacts/attack-agent-plan.json`,
   `artifacts/attack-agents/daybreak-plan-review.md`, and
   `artifacts/attack-agents/cloudflare-coverage-review.json`
5. `artifacts/generator-goal.json`
6. `artifacts/workflow-validation.json` and `artifacts/claim-validation.json`
7. `artifacts/generator-report.md`
8. `artifacts/judge-gate.json`
9. `artifacts/judge-a.json` and `artifacts/judge-b.json`
10. `artifacts/prior-art.json`
11. `artifacts/generator-usage.json`

The checked-out repository also retains `audit-output/THREAT_MODEL.md`,
`DAYBREAK_ATTACKS.md`,
`CLOUDFLARE_REVIEW.md`, `CLOUDFLARE_COVERAGE.md`,
`QUESTION_HISTORY.md`, `QUESTIONS.md`, `QUESTION_LOG.md`, `QUESTION_LOG.jsonl`,
`ATTACK_PROFILE.md` for planned project goals, `COMPONENTS.md`,
`ATTACK_AGENT_HANDOFF.md`, `GOALS.md`, `TRIED.md`, `COVERAGE.jsonl`,
`APPROACHES.jsonl`, `LEADS.jsonl`, `CLAIMS.json`, `CLOSEOUT.md`, and `FINDINGS.md` when the
generator created them. PoCs are confined to `audit-tests/`.

Do not report a finding from these artifacts without manually reproducing it
and rechecking the current official scope. Always re-check Solodit manually before
drafting a submission; the prior-art stage queries it with generic terms only and may be rate-limited.

## Telegram

The gateway runs as the unprivileged `hunter` user. Send `/start` to the bot
from the allowlisted Telegram account. Hunts can be prepared with:

```text
/hunt https://OFFICIAL-BOUNTY-SCOPE-URL
/hunt_deep https://OFFICIAL-BOUNTY-SCOPE-URL
```

The bot returns a single-use token that expires after ten minutes. Nothing
starts until the same Telegram user and chat sends `/hunt_confirm TOKEN`; use
`/hunt_cancel TOKEN` to discard it. Hunt commands work only in the allowlisted
owner's direct chat, and confirmed work runs as a separate user-systemd service.

Every launched hunt has a 12-character request id. One command answers the
agent at every stage:

```text
/hunt_reply REQUEST_ID <instruction>
```

What it does depends on the request's state:

| State | Effect |
|---|---|
| Intake, mapping, or generator running | **Steer.** The instruction is queued and written to `audit-output/OPERATOR_STEERING.md` in the generator workspace. The agent re-reads it at each phase/slice checkpoint and acknowledges it. Telegram confirms delivery. At most ten steering messages per request. |
| Verifier, judges, or prior-art running | Refused. Judges stay independent of the operator. |
| Failed in the generator | **Resume.** Fresh clean checkout at the same commit; the earlier `audit-output/` and `audit-tests/` are carried over and the agent continues from them. |
| Failed in the verifier/judges | **Judge rerun.** The earlier generator report is reused and judged by fresh sessions; the new instruction is logged but not shown to the judges. |
| Failed earlier (scope, mapping, acquisition) | **Fresh retry** with the guidance. The pinned manifest is reused when it exists. |
| Ready for human review | **Follow-up.** Like a resume, plus the previous judges' rejection reasons and missing evidence go to the generator. Fresh verifier and judges run afterwards. |

Retries and follow-ups count toward the three-per-original-hunt limit; steering
does not. Replies work only from the Telegram DM that launched the request.
Guidance and steering may select, narrow, or clarify officially in-scope work
but cannot broaden authorization, enable RPC/network access, or trigger
submission.

The agent reaches the operator only by appending `progress:`, `question:`, or
`ack:` lines to `audit-output/AGENT_UPDATES.log`. `huntctl` polls every 15
seconds and relays new complete lines to Telegram (questions and
acknowledgements immediately, progress at most once a minute, 60 lines per
run). Text present before the generator started is never relayed. Questions do
not block: the agent states its default and continues. Delivered steering is
audited in `artifacts/steering.jsonl`; steering that arrives too late is
recorded in the request state and reported as not applied.

`huntctl` sends a notification when a hunt starts, stops safely, or becomes
ready for human review. Start, failure, completion, and agent-update messages
include the request id and the matching `/hunt_reply` form;
completion also reports the exact mapped-file count. Notification delivery is best-effort and never changes
the hunt result. Notifications are delivered through the Telegram Bot API when
`TELEGRAM_BOT_TOKEN` and an allowlisted chat id are configured; otherwise they
are recorded in the local notifications log. The dedicated slash-command plugin
remains the only supported Telegram launch path. Do not send API keys or private
bounty material in chat.

## Monitoring

The monitoring plane is read-only and reconciles request state, run artifacts,
goal-loop verdicts, evidence ledgers, systemd jobs, Podman containers, and host
resource pressure. It never exposes prompts, source code, credentials, or raw
tool arguments.

During the independent fan-out, status also shows the current lane task ID,
position (for example `3/20`), and pass (`initial`, `subtle`, `other_classes`,
`daybreak`, `cloudflare_coverage`, or `integration`). Raw lane output remains available only in
the run's restricted `artifacts/attack-agents/` directory.

Over SSH:

```bash
huntctl status                    # latest request plus host pressure
huntctl status REQUEST_ID         # one request
huntctl agents REQUEST_ID         # goals, ledgers, and recent updates
huntctl queue                     # active requests and persistent queue jobs
huntctl watch REQUEST_ID          # refresh until Ctrl+C
```

From the allowlisted Telegram DM:

```text
/hunt_status [REQUEST_ID]
/hunt_agents [REQUEST_ID]
/hunt_queue
```

The browser dashboard is bound only to `127.0.0.1:9120`. Reach it through an
SSH tunnel; do not expose the port publicly:

```bash
ssh -L 9120:127.0.0.1:9120 root@95.217.132.91
```

Then open `http://127.0.0.1:9120`. The service is
`web3-hunt-monitor.service`. State transitions are appended to
`/srv/web3-hunter/state/events.jsonl`; this event stream is operational
metadata only and is safe to rotate under the server retention policy.

## Automation gate

No nightly job is installed. Add scheduling only after at least one known-bug
regression repository is detected successfully and a clean repository produces
no accepted candidate. A scheduled discovery job may create an unapproved
manifest, but it must never set `authorization.confirmed=true`.

## Any codebase: tools only when needed

`local-hunt run <scope-url>` no longer requires an EVM target. Intake and mapping pick the adapter:

- a direct GitHub repository URL starts with `generic-source` and considers all matched
  source languages; a Solidity-only mapped Foundry project switches to `evm-foundry`;
- a bounty page uses the resolver's `chain` hint initially, then checks the adapter
  against the pinned, mapped source;
- override with `adapter: <id>` on its own line in operator guidance, `HUNT_ADAPTER=<id>`, or
  `local-hunt new ... --adapter <id> --include <glob>` for a manual manifest.
An automatically inferred Foundry route is checked against the pinned checkout.
If no tracked Foundry project sits near Solidity source, the run switches to
`generic-source` without widening its approved include patterns. Explicit
adapter overrides remain in force.

`generic-source` loads the `hunt-source` workflow skill. After exact file mapping,
the controller derives a bounded tool plan from source suffixes and nearby tracked
project markers. It offers only project tools relevant to mapped code; the worker
checks availability inside the offline sandbox when a task needs one. Python,
Rust, Go, and JavaScript projects get fixed `audit-tests/` commands in the allowlist when
their markers are present. Other languages can use an explicit
`build.poc_command` in a local `build.verify_image`. The plan is routing advice,
not verification evidence.

Verification is selected when matching evidence exists (`generic-source-v1`):

1. Foundry PoCs under `audit-tests/` in a Foundry project -> the offline Foundry verifier (and
   Foundry dependency preparation runs only in that case);
2. manifest `build.verify_image` (a local `localhost/...` image, never pulled) plus
   one unambiguous Python, Rust, Go, or JavaScript `audit-tests/` layout -> run the fixed
   language command in a networkless container;
3. manifest `build.verify_image` plus an explicit `build.poc_command` (optional
   `build.build_command`) -> run that command in the same container;
4. otherwise the run is `unverified`: judges are told no executable evidence exists, and the judge
   gate is forced to `hold`. An unverified run can never reach `pass`.

Mixed monorepos: scope `include` to the relevant subtree, or force `adapter: evm-foundry` when only
the Solidity part is in scope.

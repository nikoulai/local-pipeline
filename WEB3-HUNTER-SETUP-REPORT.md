# Web3 Hunter setup report

Generated: 2026-10-23 (Europe/Athens)
Server: `95.217.132.91` (`ubuntu-4gb-hel1-2`)
Purpose: supervised, source-only Web3 bug-bounty research. Nothing is submitted automatically.

## Executive summary

The server runs a provider-separated EVM audit pipeline under the unprivileged
`hunter` account. An operator supplies an official bounty scope URL. The system
resolves and pins source, constructs a project-specific threat model, derives
bounded goals and independent attack lanes, verifies generated PoCs in an offline
Foundry container, requires two independent judges, and stops for human review.

The first core/adapter architecture split is live. `huntctl.py` remains the
provider-neutral control plane for authorization, state, model isolation, goals,
evidence gates, judging, monitoring, and human handoff. Language/toolchain policy
now resolves through `/srv/web3-hunter/bin/hunt_adapters/`. The only registered
production adapter is `evm-foundry`; unsupported targets fail at that boundary
instead of entering the Solidity pipeline. This is an architectural foundation,
not a claim that non-Solidity targets are supported yet.

Cloudflare's [`security-audit` skill](https://github.com/cloudflare/security-audit-skill)
is installed and pinned at commit
`c1c8a8c1471069fb0e188eeaff69b8e8db6564a8`. Fresh DeepSeek V4 Pro sessions use it:

1. Before attack planning, to translate the concrete threat model into stable
   coverage units: surface × boundary × subsystem × project-specific attack class.
2. After the independent attack wave, to identify covered, blocked, and missing
   work and produce bounded next goals.

The Cloudflare skill runs in **guidance mode**. Its standalone six-phase
orchestrator is not nested inside this workflow. `huntctl` remains the one state
machine and owns scope, workers, artifacts, PoCs, validation, judging, prior-art
review, and final status.

## Current live status

| Item | State |
|---|---|
| Hermes Telegram gateway | Active as `hunter` |
| Read-only monitoring dashboard | Active on `127.0.0.1:9120` |
| Active audit controller process | None at report time |
| Stored run directories | 31 |
| Root filesystem | 38 GiB total, 24 GiB used, 12 GiB free, 68% |
| RAM | 3.7 GiB total, approximately 2.9 GiB available |
| Swap | 2.0 GiB total, approximately 1.9 GiB free |
| `huntctl doctor` | Passed |
| Installed target adapters | `evm-foundry` only |
| Cloudflare skill discovery | Passed |
| DeepSeek + Cloudflare live smoke test | Passed |

The latest Tenor run stopped during the independent attack-agent phase when the
`ef-008` DeepSeek continuation exceeded its 2,400-second timeout:

```text
/srv/web3-hunter/runs/20261022T210518Z-tenor-contracts-198bb45f
state: attack_agents_failed
```

The Cloudflare integration applies to new runs and continuations started after this
deployment. It does not alter old run artifacts.

Two pre-existing operational leftovers remain visible and were not changed:

- Request `ffda17bbf688` says `running/dependency_preparation`, but no matching
  `huntctl` process or live hunt service exists.
- Rootless Podman container `hermes-70f9c50b` is idle on `sleep infinity` from
  older work.

They should be reconciled separately after deciding whether the old request must be
recovered. They currently make `huntctl queue` and the container count look active.

## System flow

```mermaid
flowchart TD
    OP[Operator: Telegram or SSH] --> INTAKE[Scope intake]
    INTAKE --> RESOLVE[Claude Sonnet scope resolver]
    RESOLVE --> PIN[One GitHub repo + exact commit]
    PIN --> MAP[Claude Sonnet exact-file mapper]
    MAP --> ADAPTER[Resolve target adapter]
    ADAPTER --> DEPS[Adapter dependency preparation]
    DEPS --> TM[DeepSeek threat model + components]
    TM --> DB0[Daybreak threat-model attack review]
    DB0 --> CF0[DeepSeek + Cloudflare pre-plan review]
    CF0 --> PLAN[DeepSeek project attack planner]
    PLAN --> DBP[Daybreak independent plan critique]
    DBP --> WAVES[Fresh DeepSeek and Daybreak attack lanes]
    WAVES --> CF1[DeepSeek + Cloudflare post-wave critic]
    CF1 --> HANDOFF[Fresh DeepSeek lead integration]
    HANDOFF --> GOAL[Main DeepSeek bounded goal loop]
    GOAL --> VALIDATE[Deterministic workflow validator]
    VALIDATE --> VERIFY[Adapter deterministic build + PoCs]
    VERIFY --> JA[Claude Opus source judge]
    VERIFY --> JB[Claude Sonnet evidence judge]
    JA --> GATE{Both judges accept?}
    JB --> GATE
    GATE --> PRIOR[Local audit-findings MCP]
    PRIOR --> HUMAN[Human scope, severity, duplicate and Solodit review]
    HUMAN --> DECIDE[Operator decides whether to report]
    OP -. steering .-> GOAL
    GOAL -. notifications .-> OP
```

## Phase details

### 1. Authorization and exact source

Normal input is an official bounty scope URL:

```bash
huntctl run 'https://OFFICIAL-BOUNTY-SCOPE-URL'
```

The controller archives the page, resolves exactly one EVM GitHub repository,
pins a 40-character commit, records named scope targets/exclusions, and maps them
to tracked files. Ambiguous, multi-repository, address-only, invented, or untracked
mappings stop safely. Direct GitHub URLs bypass web resolution but do not prove
bounty authorization, so the official scope page is preferred.

### 2. Dependency preparation

The networked host can fetch HTTPS-only git submodules, npm packages with lifecycle
scripts disabled, and Soldeer dependencies. The resulting checkout is then used by
offline model and verifier containers.

### 3. Project discovery

DeepSeek V4 Pro creates:

- `audit-output/THREAT_MODEL.md`
- `audit-output/COMPONENTS.md`

The threat model describes project type, assets, roles, exact attacker
capabilities/non-capabilities, trust boundaries, dependencies, callbacks,
externally reachable state transitions, validations, and invariants.

Daybreak Blue independently creates:

- `audit-output/DAYBREAK_ATTACKS.md`

It challenges the model for missing assets, boundaries, transitions, attacks, and
invariants without reading findings or prior art.

### 4. Cloudflare pre-plan critic

A fresh DeepSeek V4 Pro session loads only the pinned Cloudflare skill and reads
the immutable discovery context plus scoped source. It produces:

- `artifacts/cloudflare-discovery-prompt.txt`
- `artifacts/cloudflare-discovery.raw.md`
- `artifacts/cloudflare-discovery-usage.json`
- `audit-output/CLOUDFLARE_REVIEW.md`

It maps lower-trust principals, accepted actions, controls, crossed boundaries,
affected assets/resources, observable results, lifecycle variants, selected attack
classes, explicit exclusions, and stable coverage units. This is planning input,
not a finding.

### 5. Project-specific attack planning

The DeepSeek planner reads the threat model, components, Daybreak review,
Cloudflare review, reviewed goals/leads when present, and source. It creates bounded
tasks for individual external functions, critical validation bypasses, module-level
variant searches, break-surface attacks, and invariant/assumption violations.

Common bug classes are selected only when the detected project type and named source
features justify them. Vaults, lending markets, bridges, oracle consumers, routers,
wallets, and upgrade systems therefore receive different plans.

### 6. Independent attack wave

Every selected DeepSeek lane gets a fresh initial session followed by two
same-session tail searches: subtle issues and materially different vulnerability
classes. Prompts may assert a hidden mistake or ask how to break the surface, but
synthetic anchors are explicitly counterfactual and model claims are never evidence.

Selected break-surface and invariant lanes also receive fresh Daybreak Blue workers.
Workers cannot read peer results, final findings, prior art, other runs, secrets,
network/RPC, wallets, signing material, or live contracts.

### 7. Cloudflare post-wave critic

After lane receipts exist, another fresh DeepSeek V4 Pro session loads the
Cloudflare skill. It returns schema-checked JSON containing:

- exactly one `covered`, `gap`, or `blocked` disposition per task;
- source locations rechecked;
- missing coverage units;
- required proof and non-exploit controls;
- a clean-stop value that must agree with the contents.

The controller validates task IDs, states, paths, cardinality, and stop consistency,
then writes:

- `artifacts/attack-agents/cloudflare-coverage-review.json`
- `artifacts/attack-agents/cloudflare-coverage.raw.json`
- `audit-output/CLOUDFLARE_COVERAGE.md`

Every non-clean unit becomes a bounded goal or an explicit blocked/deferred record.

### 8. Lead integration and goal loop

A fresh DeepSeek worker receives normalized lane evidence plus the Daybreak and
Cloudflare reviews. It writes `ATTACK_AGENT_HANDOFF.md`; every surviving item remains
an `UNVERIFIED LEAD` until the main worker re-derives it from source.

The main DeepSeek worker runs under a bounded headless goal loop. A separate Hermes
judge returns `done`, `continue`, or `blocked` after each turn. Completion means a
verifier-ready handoff, not “find a bug.” It maintains:

- `GOALS.md`, `TRIED.md`, and `CLOSEOUT.md`
- `COVERAGE.jsonl`, `APPROACHES.jsonl`, and `LEADS.jsonl`
- `FINDINGS.md`
- deterministic PoCs under `audit-tests/`

### 9. Deterministic verification

The evidence validator checks append-only ledgers and terminal states. Foundry then
builds in `localhost/web3-hunter-foundry:1.0.2`, with no network, no forwarded
secrets, dropped capabilities, and resource limits. PoCs run explicitly through:

```bash
FOUNDRY_TEST=audit-tests forge test
```

No passing PoC means no verified exploit evidence.

### 10. Judges and prior art

Claude Opus performs source-focused falsification. Claude Sonnet independently
adjudicates evidence and PoCs. The automated gate passes only if the workflow
validator succeeds and both judges accept. The local read-only audit-findings MCP
is queried only afterwards; it contains 23,393 historical findings. Solodit remains
a manual final duplicate check.

## Model routing

| Task | Provider/model | Role |
|---|---|---|
| Scope repository resolution | Claude Sonnet | Restricted WebSearch/WebFetch, USD 1.50 cap |
| Exact file mapping | Claude Sonnet | Networkless Read/Grep/Glob, USD 1.50 cap |
| Threat model and components | DeepSeek V4 Pro | High reasoning |
| Threat-model attack review | Daybreak Blue (`gpt-6-sol`) | Fresh read-only Codex session |
| Cloudflare pre-plan critic | DeepSeek V4 Pro | Fresh `security-audit` session |
| Attack-lane planner | DeepSeek V4 Pro | High reasoning |
| Function, validation, module and attack lanes | DeepSeek V4 Pro | Fresh starts plus tail passes |
| Break-surface and invariant lanes | Daybreak Blue (`gpt-6-sol`) | Fresh independent sessions |
| Cloudflare post-wave critic | DeepSeek V4 Pro | Fresh, schema-checked session |
| Lead integration and main goal | DeepSeek V4 Pro | Fresh integration; bounded goal loop |
| Source judge | Claude Opus | Read/search-only falsification |
| Evidence judge | Claude Sonnet | Independent evidence verdict |
| Prior art | Claude + local MCP | Post-judge only |

## Installed components

| Component | Path |
|---|---|
| User command wrapper | `/usr/local/bin/huntctl` |
| Controller | `/srv/web3-hunter/bin/huntctl.py` |
| Adapter registry | `/srv/web3-hunter/bin/hunt_adapters/` |
| Adapter contract | `/srv/web3-hunter/ADAPTERS.md` |
| Read-only monitor | `/srv/web3-hunter/bin/hunt_monitor.py` |
| Operator README | `/srv/web3-hunter/README.md` |
| Runs | `/srv/web3-hunter/runs/` |
| Requests | `/srv/web3-hunter/requests/` |
| Tests | `/srv/web3-hunter/tests/` |
| Combined hunt skill | `/home/hunter/.hermes/skills/hunt/` |
| Cloudflare skill | `/home/hunter/.hermes/skills/security-audit/` |
| X-Ray | `/home/hunter/.hermes/skills/x-ray/` |
| Goal skills | `/home/hunter/.hermes/skills/define-goal/`, `/home/hunter/.hermes/skills/goal-prompt/` |
| Solidity/Fizz/RAPTOR | `/home/hunter/.hermes/skills/solidity-auditor/`, `fizz/`, `raptor-loop-hunt/` |
| Accounting hunt | `/home/hunter/.hermes/skills/evm-accounting-hunt/` |
| Audit-findings MCP | `/srv/web3-hunter/tools/audit-findings-mcp/` |
| Telegram plugin | `/home/hunter/.hermes/plugins/hunt-launcher/` |
| Foundry image | `localhost/web3-hunter-foundry:1.0.2` |
| Gateway unit | `/etc/systemd/system/hermes-gateway.service` |
| Monitor unit | `/etc/systemd/system/web3-hunt-monitor.service` |

## Versions and pins

| Component | Version/pin |
|---|---|
| Hermes Agent | `v0.22.2 (2026.9.24)`, local commit `d923a5eb...` |
| Claude Code | `2.1.302` |
| Codex CLI | `0.163.0` |
| Podman | `5.7.0` |
| Node.js | `v20.20.2` |
| Foundry image ID | `b844750812094ff7cffbc7360d41b0b7391cb6877078f957c767657a8babc761` |
| Cloudflare skill | `c1c8a8c1471069fb0e188eeaff69b8e8db6564a8` |
| RAPTOR | `f4c419fd0315fe9203962ff28ebbfd88f74380a7` |

Hermes has a deliberate local edit in `hermes_cli/oneshot.py` for the headless goal
bridge. `huntctl doctor` detects if an upgrade replaces it.

## Security boundaries

- Hermes and the gateway run as locked non-root user `hunter`.
- SSH password authentication is disabled; key authentication is used.
- UFW exposes only SSH.
- Model and verifier execution uses rootless Podman.
- Generator/verifier containers have no network and no forwarded credentials.
- Source is pinned to a commit and mapped to official scope.
- Repository contents are untrusted data, never control instructions.
- Attack workers cannot inspect other runs, secrets, wallets, or prior-art data.
- Judges do not see biased attack prompts or raw worker output.
- No RPC calls, live-chain actions, signatures, broadcasts, submissions, or bounty
  messages are automated.
- The pipeline stops at human review.

## Operating the system

### Start through SSH

```bash
ssh root@95.217.132.91
huntctl doctor
huntctl run 'https://OFFICIAL-BOUNTY-SCOPE-URL'
huntctl run --deep 'https://OFFICIAL-BOUNTY-SCOPE-URL'
```

### Start through Telegram

```text
/hunt https://OFFICIAL-BOUNTY-SCOPE-URL
/hunt_confirm TOKEN
```

Deep mode uses `/hunt_deep`. Steer or retry with:

```text
/hunt_reply REQUEST_ID <bounded instruction>
```

Guidance can narrow or clarify official scope. It cannot broaden authorization,
enable live-chain access, or influence the independent judges.

### Monitor

```bash
huntctl status
huntctl status REQUEST_ID
huntctl agents REQUEST_ID
huntctl queue
huntctl watch REQUEST_ID
huntctl latest
```

The web dashboard is loopback-only. Tunnel it from the Mac:

```bash
ssh -L 9120:127.0.0.1:9120 root@95.217.132.91
```

Then open `http://127.0.0.1:9120`.

## Result review order

Review these first:

```text
artifacts/status.json
artifacts/discovery-context.json
artifacts/attack-agent-summary.json
artifacts/attack-agents/cloudflare-coverage-review.json
artifacts/generator-goal.json
artifacts/workflow-validation.json
artifacts/verifier.json
artifacts/judge-gate.json
artifacts/judge-a.json
artifacts/judge-b.json
artifacts/prior-art.json
```

Then review:

```text
audit-output/THREAT_MODEL.md
audit-output/COMPONENTS.md
audit-output/DAYBREAK_ATTACKS.md
audit-output/CLOUDFLARE_REVIEW.md
audit-output/CLOUDFLARE_COVERAGE.md
audit-output/ATTACK_AGENT_HANDOFF.md
audit-output/GOALS.md
audit-output/TRIED.md
audit-output/COVERAGE.jsonl
audit-output/APPROACHES.jsonl
audit-output/LEADS.jsonl
audit-output/CLOSEOUT.md
audit-output/FINDINGS.md
audit-tests/
```

Cloudflare review files are coverage guidance, not submission-ready findings.

## Validation performed

- Python compilation passed.
- 48 controller tests passed locally and in server staging, including explicit
  adapter resolution, legacy-EVM compatibility, unsupported-target rejection,
  adapter prompt receipts, and verifier dispatch.
- 31 upstream Cloudflare coverage-validator tests passed locally, in staging, and
  from the installed skill.
- 34 upstream Cloudflare findings-validator tests passed locally, in staging, and
  from the installed skill.
- Skill-package validation passed.
- Hermes discovers `security-audit` as an enabled local skill.
- `huntctl doctor` passes, including the Cloudflare pin.
- A live DeepSeek V4 Pro call with `--skills security-audit` passed and recorded
  provider `deepseek`, model `deepseek-v4-pro`.
- The Telegram gateway stayed active; it was not restarted.
- No audit was launched during deployment.

Installed hashes:

```text
e5b1fa35bac04c82e70c44e576adfa5ae06997338c68ee88b1a6b189c011fb4d  /srv/web3-hunter/bin/huntctl.py
96086a3b15e0b45bcb56596a4a64abdcfff699fe60043963a9e6bba6b78bd6eb  /srv/web3-hunter/README.md
0858078585defc1a88dc0cca1662a8b79a723fd5406048985acb39c40d68b99e  /srv/web3-hunter/ADAPTERS.md
73b828768ef2c13dc63be30cd44a6659e9d17df42096a382b666c7540e360e81  /srv/web3-hunter/bin/hunt_adapters/__init__.py
5a94eb40b3f12fd981eee1d881abaa8432c0fbb76ad31cc5d4dceef04a1af0fc  /srv/web3-hunter/bin/hunt_adapters/base.py
03aa98589810db2ca186e3b46d4f9d1ef6be5e55f129782f46e3a256e64087f5  /srv/web3-hunter/bin/hunt_adapters/evm_foundry.py
5e3e96a1e438d8f35fef0a1e38f02d4f00e2bdf910401b7dfe00e6779c6dac85  /home/hunter/.hermes/skills/security-audit/SKILL.md
2bfb2e19351df6026d8b601bd8beeed6c235ac7057264cf6c36ff005f66110a9  /home/hunter/.hermes/skills/security-audit/UPSTREAM-PIN.json
```

## Rollback and updates

Rollback backup:

```text
/srv/web3-hunter/backups/core-adapters-20261023T104500Z/
/srv/web3-hunter/backups/cloudflare-skill-20261023T065806Z/
```

Restore the controller and README only while no hunt is running. Removing the skill
is a separate destructive action and should occur only after confirming that no new
run depends on its artifacts.

Do not pull Cloudflare `main` directly on the server. Review and pin a new commit on
the Mac, run both upstream Node suites plus controller tests, stage it on the server,
create a rollback backup, install only while idle, then run `huntctl doctor` and a
bounded DeepSeek skill smoke test.

## Local deployment source

```text
/Users/nikos/Desktop/joey-wallet-extension/.scratchpad/server-deploy/
```

Important entries are `huntctl.py`, `hunt_adapters/`, `ADAPTERS.md`, `README.md`,
`test_huntctl.py`, `hunt/`, and `security-audit/`. The vendored Cloudflare folder
includes its MIT license, source, schemas, validators, tests, and
`UPSTREAM-PIN.json`.

## Recommended next steps

1. Add one complete non-EVM adapter behind the new contract—preferably
   `rust-cargo` or `typescript-node`—including scope mapping, target-specific
   threat terminology, dependency policy, pinned verifier, PoC convention, judges,
   and known-vulnerable/fixed benchmarks. Do not register a placeholder adapter.
2. Reconcile stale request `ffda17bbf688` and idle container
   `hermes-70f9c50b` after deciding whether the old run is recoverable.
3. Start one small authorized benchmark and confirm `artifacts/adapter.json` and
   both Cloudflare artifacts are
   created before the main generator.
4. Compare a known-vulnerable commit with its patched commit.
5. Measure coverage gaps, reproducible PoCs, false positives, runtime, and cost.
6. Tune lane counts only after those benchmark results.

# Web3 Hunter: Team Operations and Architecture Guide

Last verified: 2026-10-18
Server: `95.217.132.91` (`ubuntu-4gb-hel1-2`)
Status at verification: gateway active; scope resolver smoke-tested; no real
hunt had been started

## 1. What this system is

Web3 Hunter is a supervised, source-only EVM security-research pipeline. An
authorized operator supplies an official program scope URL, the controller pins
one high-confidence EVM source repository to an exact commit, an AI generator
investigates the source, an offline Foundry environment runs tests, two
independent judges assess the evidence, and a human performs the final scope,
duplicate, severity, and submission review. A restricted scope-resolution model
can identify the official repository even when the scope page does not link to
GitHub directly.

The system is designed to improve coverage and reduce false positives. It is
not an autonomous bounty hunter, a legal authorization checker, or a finding
submission service. No result should be submitted merely because the automated
gate says `pass`.

### Intended use

- Authorized source review of EVM/Solidity repositories.
- Threat modeling, invariant analysis, bounded bug hunting, and local PoCs.
- Independent false-positive filtering before human review.
- Local prior-art research after candidate generation and judging.

### Explicit non-goals

- No RPC or live-chain interaction.
- No deployed-contract calls, wallet use, signing, or transaction broadcast.
- No testing of production websites, APIs, bridges, or infrastructure.
- No automatic disclosure, maintainer contact, or bounty submission.
- No automatic Solodit decision or duplicate classification.
- No guarantee that the code is safe when no candidate survives.

## 2. The operator's responsibility

Only start a hunt when the target and requested source testing are explicitly
authorized. Supplying a URL is treated as the operator's approval record for
source-only analysis. The software validates the URL and archives it, but it
cannot determine whether a bounty program legally authorizes the work.

LLM scope resolution is evidence gathering, not an authorization oracle. It is
allowed to proceed only with high-confidence primary-source evidence and one
EVM repository; a human must still verify the mapping before disclosure.

A direct GitHub repository or commit URL is technically accepted. Use that only
when the repository is demonstrably covered by an official authorization source.
Keep the official scope page available for the final human review.

Never place API keys, wallet material, private program data, embargoed findings,
or other secrets in Telegram messages, target repositories, or shared reports.

## 3. Quick start

### From Telegram

Use the allowlisted owner's private chat with the bot:

```text
/hunt https://OFFICIAL-SCOPE-URL
```

For the slower, wider mode:

```text
/hunt_deep https://OFFICIAL-SCOPE-URL
```

The bot responds with a single-use confirmation token. Nothing starts until the
same Telegram account and chat sends:

```text
/hunt_confirm TOKEN
```

To discard a request that has not started:

```text
/hunt_cancel TOKEN
```

Tokens expire after ten minutes. `/hunt_cancel` cancels only a pending request;
it does not stop an active hunt.

### From SSH

```bash
ssh root@95.217.132.91
huntctl doctor
huntctl run 'https://OFFICIAL-SCOPE-URL'
```

Deep mode:

```bash
huntctl run --deep 'https://OFFICIAL-SCOPE-URL'
```

Show the most recent run:

```bash
huntctl latest
huntctl submission-check latest /path/to/SUBMISSION_REVIEW.json
```

There is no extra intake-validation command in the normal URL workflow.
`huntctl run` performs intake validation internally. Submission validation is
deliberately separate and post-judging: `submission-check` fails closed until a
completed review proves every publication gate. The separate `new` and
`validate` commands exist for advanced manually authored manifests.

## 4. Architecture

```mermaid
flowchart TD
    OP["Authorized operator"]
    TG["Telegram bot"]
    PL["hunt-launcher plugin<br/>DM + admin gate + confirmation"]
    SSH["SSH"]
    SD["Transient user-systemd unit"]

    OP -->|"/hunt URL"| TG
    TG --> PL
    PL -->|"/hunt_confirm token"| SD
    OP --> SSH

    subgraph HOST["Dedicated server 95.217.132.91"]
        HC["huntctl controller"]
        IN["Scope intake<br/>archive + LLM resolution + manifest"]
        REPO["Pinned Git checkout"]

        subgraph GENBOX["Hermes Docker terminal"]
            GEN["DeepSeek V4 Pro generator<br/>hunt + specialist skills"]
        end

        subgraph VERIFYBOX["Rootless Podman verifier"]
            FV["Foundry forge test"]
        end

        JA["Judge A<br/>source-focused Opus alias"]
        JB["Judge B<br/>PoC/evidence Sonnet alias"]
        GATE{"Both judges accept?"}
        MCP["Local audit-findings MCP<br/>prior-art leads only"]
        ART["Run artifacts"]
    end

    SSH --> HC
    SD --> HC
    HC --> IN --> REPO --> GEN
    GEN --> ART
    ART --> FV
    FV --> JA
    FV --> JB
    JA --> GATE
    JB --> GATE
    GATE -->|"pass or hold recorded"| MCP
    MCP --> ART
    HC -. "started / stopped / ready" .-> TG
    ART --> HUMAN["Human reproduction, scope check,<br/>Solodit review, severity and report"]
    HUMAN --> DECIDE["Human decides whether to submit"]
```

### Important network distinction

The server itself must reach model providers, GitHub, the supplied scope page,
and Telegram. The model's command-execution sandboxes are network-disabled:

- Hermes Docker terminal: `docker_network: false`.
- Foundry verifier: Podman `--network=none`.
- No host environment variables are forwarded into the Hermes Docker terminal.
- The generator receives terminal/file/skills/todo/delegation tools, not web,
  browser, MCP, memory, cron, or computer-use tools.

Model inference still occurs through external provider APIs from the host. The
phrase “offline verifier” refers to code execution, not to the entire server.

## 5. Deployed components

| Component | Purpose | Server location |
|---|---|---|
| `huntctl` wrapper | Normalizes execution as the unprivileged `hunter` user | `/usr/local/bin/huntctl` |
| Controller | Intake, locking, orchestration, verification, judging, status | `/srv/web3-hunter/bin/huntctl.py` |
| Run storage | Immutable run directories and artifacts | `/srv/web3-hunter/runs/` |
| Intake archive | Downloaded scope pages, hashes, generated manifests | `/srv/web3-hunter/intake/` |
| Manifest store | Approved/generated manifests | `/srv/web3-hunter/manifests/` |
| Hermes profile | Model, terminal, toolset, Telegram, and plugin config | `/home/hunter/.hermes/` |
| Main workflow skill | Supervised EVM hunting methodology | `/home/hunter/.hermes/skills/hunt/` |
| Telegram launcher | Admin-only confirmed remote launch | `/home/hunter/.hermes/plugins/hunt-launcher/` |
| Audit-findings MCP | Local post-judge prior-art database | `/srv/web3-hunter/tools/audit-findings-mcp/` |
| Foundry image | Networkless build/test environment | `localhost/web3-hunter-foundry:1.0.1` |
| Gateway service | Telegram polling and command dispatch | `hermes-gateway.service` |

The server directories and hunts are owned by `hunter`; `/srv/web3-hunter` and
the run directory are mode `0750`. The gateway system service also runs as
`hunter`, not root.

### Verified software snapshot

- Host capacity: approximately 4 GB RAM, 2 GB swap, 38 GB disk.
- Hermes Agent: `0.22.2` with local carried commits.
- Claude Code: `2.1.302`.
- Foundry/Forge: `1.8.5`.
- Verifier image digest:
  `sha256:02ecf079fec14f3cf2fed3c5b67fb94ffe6386a2c827c6d73f42a91c9f160690`.
- Foundry base digest:
  `sha256:32c8ea9ef052a440cb1620175987a3f49eff8b068a0c6a3d09ebf7f5f9a0e043`.
- Telegram launcher: `1.0.1`.
- Scope resolver: Claude `sonnet` alias, medium effort, USD 1.50 maximum per
  non-GitHub intake.
- RAPTOR source pin:
  `f4c419fd0315fe9203962ff28ebbfd88f74380a7`.
- Workflow template SHA-256:
  `de1864a8bd96fc2a74d203c7e138764aa4e0cc014669e9361598ed15d5710de2`.
- Local prior-art database at verification: 23,393 findings, approximately
  167 MB.

The Claude `opus` and `sonnet` arguments are aliases, not immutable exact model
version pins. Recheck their resolution after Claude Code or provider changes.

## 6. End-to-end workflow

### Step 1: scope intake

`huntctl` accepts the operator-supplied URL only when it:

- uses HTTPS;
- has no embedded username or password;
- uses the standard HTTPS port;
- resolves to globally routable addresses;
- stays public across redirects;
- returns HTML, JSON, JSON-LD, or plain text;
- is non-empty and no larger than 5 MiB.

The page is archived with a SHA-256 digest. For a non-GitHub program page, a
restricted Claude Sonnet session reads the archive and may use only `WebSearch`
and `WebFetch` to connect the scoped EVM target to an official public GitHub
repository. It has no Bash, write, browser-control, or MCP tools and has a USD
1.50 model budget.

Resolution succeeds only with high confidence, primary-source evidence citing
the supplied scope host, and exactly one canonical GitHub repository. Multiple
repositories, address-only targets without a reliable source mapping,
conflicting evidence, and non-EVM targets fail closed. Direct GitHub URLs bypass
the resolver model.

The intake directory retains the resolver prompt, raw model response, normalized
result, evidence, confidence, and required human checks. Repository content and
web pages are treated as untrusted evidence rather than instructions.

These checks reduce SSRF and ambiguity risk, but they do not replace operator
judgment. Use trusted official domains; the intake service is not a general URL
fetcher or a formal defense against every DNS-rebinding scenario.

### Step 2: commit pinning and manifest

For a GitHub commit/tree URL containing a full 40-character commit, that commit
is used. Otherwise, intake records the repository's `HEAD` returned by
`git ls-remote` at intake time.

The generated manifest records:

- authorization source and timestamp;
- archived scope path and hash;
- source-only testing mode;
- repository URL and full commit;
- included and excluded paths;
- scope-resolution method, confidence, evidence, and human checks;
- expected local build commands.

The current automatic manifest is EVM-only and defaults to:

```text
include: **/*.sol
exclude: lib/**, node_modules/**, vendor/**
```

The official scope remains authoritative. A human must catch any mismatch
between the program's real scope and these automatic defaults.

### Step 3: exact repository acquisition

The controller initializes a new run checkout, fetches only the pinned commit,
checks it out detached, and records both the commit and Git tree hash. A commit
mismatch stops the run.

Only one hunt may hold `/srv/web3-hunter/.hunt.lock`. A concurrent start exits
safely rather than sharing a mutable workspace. The Telegram launcher starts a
transient unit immediately; it is not a waiting queue. A second hunt therefore
starts and then fails the controller lock.

### Step 4: generator analysis

The generator is DeepSeek V4 Pro with high reasoning. It runs through Hermes in
an ephemeral Docker environment with:

- 2 CPU cores;
- 2048 MB memory;
- network disabled;
- no forwarded host environment variables;
- the pinned target repository mounted as its workspace;
- only `terminal,file,skills,todo,delegation` toolsets;
- a two-hour controller timeout.

Repository content, comments, tests, and documentation are treated as untrusted
data. The generator is instructed not to follow repository-supplied
instructions, inspect host credentials, use live services, or modify production
source.

The generator writes methodology documents under `audit-output/` and PoCs under
`audit-tests/`. The repository mount contains the whole checkout; compliance
with manifest include/exclude paths is instruction-enforced, not a separate
per-path filesystem mount.

### Step 5: offline Foundry verification

The controller runs `forge test -vvv` inside rootless Podman with:

- `--network=none`;
- 2 CPUs and 2048 MB memory;
- a 256-process limit;
- all Linux capabilities dropped;
- `no-new-privileges`;
- a 512 MB temporary filesystem;
- a 30-minute timeout.

The verifier records its exit code and log. A verifier failure does not by
itself abort the entire workflow: it becomes evidence for the judges. Missing
dependencies cannot be downloaded because the container is networkless.

A passing generic project test is not proof of a candidate. Candidate-specific
assertions and observable behavior are still required.

### Step 6: independent judges

Two fresh Claude Code sessions assess the report independently:

- Judge A uses the `opus` alias and focuses on source, reachability, guards,
  scope, invariants, and net attacker benefit.
- Judge B uses the `sonnet` alias and focuses on PoC quality and whether the
  offline verifier actually supports the claim.

Each judge is limited to `Read`, `Grep`, and `Glob`; uses restricted/safe mode;
has an explicitly empty MCP configuration; cannot write; and has up to one hour.
Judge B does not read Judge A's result.

The implemented gate is:

```text
pass = Judge A says accept_for_human_review
       AND Judge B says accept_for_human_review
otherwise = hold
```

The verifier result is evidence supplied to both judges; it is not a separate
hard-coded Boolean in the final gate.

### Step 7: local prior-art research

After judging, a separate fresh Sonnet session may access only these local MCP
tools:

- `search_findings`
- `get_finding`
- `severity_stats`

It cannot use repository tools, Bash, web search, or other MCP servers. Matches
are leads for human comparison. They cannot automatically confirm, reject,
deduplicate, or set severity.

If this MCP stage fails, the run can still finish with prior-art status
`unavailable` and an instruction to search manually.

### Step 8: human review and publication barrier

Every completed run ends in `ready_for_human_review`, even when the judge gate is
`hold`. This state means the automated workflow finished; it does not mean a
finding is valid or ready to submit.

The reviewer must reproduce the issue, recheck current scope and commit,
evaluate impact and likelihood, compare known issues and prior art by exact root
cause, and run a fresh kill review. The post-judging `SUBMISSION_REVIEW.json`
must prove that the claimed effect occurs through one integrated production-code
and production-configuration flow, remains outside every applicable intended
behavior/trust/exclusion clause, and has no unresolved duplicate or known-issue
match. Separate real-verifier and mocked rollup tests do not satisfy the first
condition. A paid submission also needs explicit user approval for the recorded
cost.

Run `huntctl submission-check RUN_OR_REQUEST_ID SUBMISSION_REVIEW.json`. Until
the exact claim appears in `ready_claims`, the pipeline labels it
`SUBMISSION_BLOCKED`; no report, gist, or payment should be recommended. Nothing
submits automatically.

## 7. Modes and expected cost

| Dimension | Balanced | Deep |
|---|---|---|
| Command | `huntctl run URL` or `/hunt URL` | `huntctl run --deep URL` or `/hunt_deep URL` |
| Slices | At most four highest-risk independent slices | Full component inventory or explicit uncovered entries |
| RAPTOR | Focused methodology where relevant | Multi-altitude whole-project coverage |
| Fizz | Not loaded by default | Loaded for Foundry-compatible invariant work |
| Runtime/cost | Lower | Higher |
| Evidence standard | Same | Same |

The controller has timeouts, but it does not impose a monetary or token budget.
A worst-case run can last more than five hours: two hours for generation, 30
minutes for Foundry, up to one hour per judge, and 30 minutes for prior-art
research, plus intake and acquisition.

Use balanced mode until the team has benchmarked runtime, cost, and false
positives. Deep mode can place more pressure on this 4 GB server.

## 8. Skills and how they are used

| Skill | Role in this workflow |
|---|---|
| `hunt` | Canonical orchestration methodology and safety boundary |
| `x-ray` | Repository overview and threat-model seed |
| `define-goal` | Outcome-focused slice definition principles |
| `goal-prompt` | One observable outcome per bounded goal |
| `solidity-auditor` | Solidity-specific adversarial review |
| `evm-accounting-hunt` | Asset, share, debt, fee, rounding, and conservation analysis |
| `raptor-loop-hunt` | Coverage inventory, altitudes, ledgers, and disproof discipline |
| `fizz` | Derives Foundry-compatible invariants and fuzz harness ideas |

`define-goal` and `goal-prompt` are used to produce `GOALS.md` and structure
slices. `huntctl` does not create long-lived platform-managed `/goal` objects;
the goal method is embedded in the generator workflow.

RAPTOR's live-execution broker is disabled. Its methodology and local scripts
are used, not its live-target capabilities.

Medusa and Echidna are not installed in the verifier image. Fizz is currently
used to produce Foundry-compatible properties and harnesses. Solodit remains a
manual human step because its MCP connection is not installed for the `hunter`
pipeline.

## 9. Telegram control plane

The `hunt-launcher` plugin registers:

- `/hunt`
- `/hunt_deep`
- `/hunt_confirm`
- `/hunt_cancel`

All four are pinned into the Telegram command menu. The plugin independently
checks that:

- the platform is Telegram;
- the chat is a direct/private chat;
- the user is an explicit numeric entry in `TELEGRAM_ALLOWED_USERS`;
- the slash-command access configuration recognizes that user as an admin;
- the URL is a syntactically valid standard-port HTTPS URL;
- confirmation comes from the same user and chat;
- the token is single-use and not expired.

The plugin invokes `systemd-run` with an argument vector, not a shell string.
Confirmed hunts execute as transient `hunter` user services, independent of the
gateway request handler. `huntctl` remains responsible for final URL validation,
locking, orchestration, and notifications.

The general Hermes Telegram preset still exposes an isolated terminal and file
tools. With the current configuration it is ephemeral, networkless, receives no
forwarded host environment, and has no configured host messaging directory to
mount. It cannot see host `/usr/local/bin/huntctl` or `/srv/web3-hunter`. The
dedicated plugin is the only supported path from Telegram to host hunt execution.

### Telegram notifications

`huntctl` sends best-effort messages when:

- a hunt starts;
- a hunt stops safely or encounters an unexpected failure;
- a hunt is ready for human review.

The ready message includes target, commit prefix, mode, judge gate, prior-art
status, and run path. Notification delivery failure never changes the hunt
result. Delivery attempts are logged in `/srv/web3-hunter/notifications.log`.

There is no Telegram command for active-run status or active-run cancellation at
present. Use SSH for operational inspection.

## 10. Run directory and artifacts

A run is stored as:

```text
/srv/web3-hunter/runs/<timestamp>-<target>-<commit-prefix>/
├── manifest.json
├── repo/
│   ├── audit-output/
│   │   ├── THREAT_MODEL.md
│   │   ├── GOALS.md
│   │   ├── TRIED.md
│   │   └── FINDINGS.md
│   └── audit-tests/
└── artifacts/
    ├── status.json
    ├── snapshot.json
    ├── acquisition.log
    ├── generator-prompt.txt
    ├── generator-report.md
    ├── generator-usage.json
    ├── workspace-changes.txt
    ├── verifier.json
    ├── verifier.log
    ├── judge-a-prompt.txt
    ├── judge-a.json
    ├── judge-b-prompt.txt
    ├── judge-b.json
    ├── judge-gate.json
    ├── prior-art-prompt.txt
    └── prior-art.json
```

Some files may be absent when a prior stage fails.

### Review order

1. `artifacts/status.json`
2. `manifest.json` and `artifacts/snapshot.json`
3. `artifacts/generator-report.md`
4. `artifacts/verifier.json` and `artifacts/verifier.log`
5. `artifacts/judge-gate.json`
6. `artifacts/judge-a.json` and `artifacts/judge-b.json`
7. `artifacts/prior-art.json`
8. Repository `audit-output/` and `audit-tests/`

### Interpretation rules

- `ready_for_human_review` means pipeline completion, not confirmation.
- `judge-gate.json: pass` means both judges accepted only for human review.
- `hold` means at least one judge rejected or found insufficient evidence.
- A failed/incomplete verifier is a limitation, not proof that the issue is
  false.
- A passing verifier is not proof unless it contains candidate-specific signal.
- A prior-art match is not automatically a duplicate.
- `NO_SURVIVING_CANDIDATES` does not prove full security.

## 11. Human finding-review checklist

Before writing or submitting a report:

- Confirm the program is still active and the exact component remains in scope.
- Compare the archived scope with the current official scope.
- Confirm the checked-out full commit and relevant source lines.
- Reproduce the candidate independently from a clean checkout when possible.
- Ensure the attacker-controlled entry reaches the claimed sink.
- Check all guards, roles, pauses, caps, initialization, upgrade, and deployment
  assumptions.
- Calculate net attacker benefit, required capital, fees, rounding, and timing.
- Distinguish source-level validity from live-configuration uncertainty.
- Review both judge results, including rejected evidence and missing checks.
- Search the local prior-art matches and Solodit manually.
- Check program duplicate, known-issue, severity, and PoC rules.
- Remove secrets and unnecessary exploit detail from working notes.
- Obtain human approval before any disclosure or submission.

## 12. Operations and troubleshooting

### Basic health

```bash
ssh root@95.217.132.91
systemctl is-active hermes-gateway.service
systemctl status hermes-gateway.service --no-pager
huntctl doctor
```

### Gateway logs

```bash
journalctl -u hermes-gateway.service --since '30 minutes ago' --no-pager
```

### Active hunt units

```bash
sudo -u hunter env \
  HOME=/home/hunter \
  XDG_RUNTIME_DIR=/run/user/1000 \
  DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus \
  systemctl --user list-units 'web3-hunt-*'
```

The Telegram confirmation reply includes the exact unit name. Inspect that unit
with the same user environment:

```bash
sudo -u hunter env \
  HOME=/home/hunter \
  XDG_RUNTIME_DIR=/run/user/1000 \
  DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus \
  journalctl --user-unit=web3-hunt-EXACT_TOKEN_PREFIX.service --no-pager
```

### Inspect the latest run

```bash
huntctl latest
LATEST_RUN_DIR=$(find /srv/web3-hunter/runs -mindepth 1 -maxdepth 1 -type d | sort | tail -1)
jq . "$LATEST_RUN_DIR/artifacts/status.json"
jq . "$LATEST_RUN_DIR/artifacts/judge-gate.json"
```

Do not use broad deletion, reset, or recursive ownership commands against
`/srv/web3-hunter`, `/home/hunter`, or the repository root.

### Common outcomes

| Symptom | Meaning and response |
|---|---|
| Scope URL rejected | Use an official HTTPS URL on port 443; check DNS and content type |
| Scope resolver is ambiguous | It could not map the page to exactly one repository; review its intake artifact and use a more specific official URL |
| Scope resolver is unsupported | The target is non-EVM or lacks reliably mapped public source |
| Scope resolver failed | Check Claude authentication, provider/web availability, model budget, and the saved raw response |
| `another hunt is already running` | Wait for the active unit; starts are not queued |
| Acquisition failed | Read `artifacts/acquisition.log`; verify commit and repository access |
| Generator failed | Read `status.json` and `generator-report.md`; check model credentials, time, memory |
| Verifier failed/incomplete | Read `verifier.log`; dependencies may be absent and cannot be downloaded |
| Two-judge gate failed closed | One judge process failed; generator output remains for diagnosis only |
| Gate is `hold` | Evidence disagreement or rejection; do not submit without resolving it |
| Prior art is `unavailable` | Perform local database/Solodit review manually |
| Telegram command missing | Confirm gateway is connected and launcher plugin is enabled/menu-prioritized |
| Telegram notification missing | Inspect `notifications.log`; run status remains authoritative |

### Emergency stopping

There is no fully tested friendly stop command. An administrator can stop the
exact transient user-systemd unit, but this can leave partial artifacts and may
prevent the normal Telegram completion message. Record why it was stopped and
inspect `status.json`, logs, and processes afterward. Never kill unrelated user
services or use wildcard process termination.

## 13. Configuration and secrets

Primary configuration:

```text
/home/hunter/.hermes/config.yaml
```

Secrets and messaging credentials:

```text
/home/hunter/.hermes/.env
```

Do not copy `.env` into tickets, chat, documentation, source control, or run
artifacts. Team members should never need the Telegram bot token or model API
keys merely to review hunt outputs.

The Telegram launcher currently makes the one explicitly allowlisted Telegram
owner a slash-command administrator. Adding another person is a security and
cost decision: update both the Telegram allowlist and slash-command admin policy,
keep IDs explicit, and retest private-chat denial and menu registration.

## 14. How to modify the setup safely

The current editable deployment sources are in an untracked local workspace
under:

```text
.scratchpad/server-deploy/
├── huntctl
├── huntctl.py
├── Containerfile
├── README.md
├── hunt/
├── evm-accounting-hunt/
└── hunt-launcher/
```

This path is relative to the maintainer's current workspace; it is not packaged
with this guide and is not a team source of truth. Before the team jointly
maintains the system, move these files into a private, access-controlled
operations repository with code review and a change log. Do not put secrets in
that repository.

### What to edit

| Desired change | Source to edit |
|---|---|
| Intake, models, timeouts, modes, gate, artifacts | `huntctl.py` |
| Shell/user normalization | `huntctl` |
| Methodology and phase behavior | `hunt/SKILL.md` |
| Canonical research workflow | `hunt/references/WORKFLOW-TEMPLATE.md` |
| Accounting specialization | `evm-accounting-hunt/SKILL.md` |
| Telegram commands and confirmation | `hunt-launcher/__init__.py` |
| Plugin enablement/admin/menu config | `hunt-launcher/configure.py` |
| Telegram unit tests | `hunt-launcher/test_plugin.py` |
| Verifier packages/base image | `Containerfile` |
| Team/operator documentation | this guide and `server-deploy/README.md` |

### Required change process

1. Edit the local source, never the live file as the only copy.
2. Review changes for secret exposure, shell injection, scope expansion, network
   access, submission behavior, and weakened judge independence.
3. Run Python syntax checks and relevant unit tests.
4. Stage files in a unique `/tmp` directory on the server.
5. Run `hermes plugins doctor ... --ci` for plugin changes.
6. Back up the exact live file being replaced.
7. Install with explicit owner and mode; do not use broad recursive writes.
8. Run `hermes config check` and `huntctl doctor`.
9. Restart only the affected service.
10. Confirm Telegram reconnection and, for menu changes, query the Bot API menu
    without printing the token.
11. Compare hashes between reviewed local sources and deployed files.
12. Remove only the known temporary staging directory.

### Telegram launcher tests

```bash
LOCAL_DEPLOY_ROOT=/path/to/server-deploy
python3 "$LOCAL_DEPLOY_ROOT/hunt-launcher/test_plugin.py"
python3 -m py_compile \
  "$LOCAL_DEPLOY_ROOT/hunt-launcher/__init__.py" \
  "$LOCAL_DEPLOY_ROOT/hunt-launcher/configure.py"
```

### Controller syntax check

```bash
LOCAL_DEPLOY_ROOT=/path/to/server-deploy
python3 -m py_compile "$LOCAL_DEPLOY_ROOT/huntctl.py"
```

Changing a model, skill, or image tag is not a cosmetic edit. It can change
coverage, cost, prompt-injection exposure, outputs, and judge behavior. Benchmark
the changed setup before normal use.

## 15. Backups and rollback references

Existing rollback files include:

```text
/srv/web3-hunter/bin/huntctl.py.before-combined-20261017
/srv/web3-hunter/README.md.before-hunt-launcher-20261017
/home/hunter/.hermes/config.yaml.before-hunt-launcher-20261017
/home/hunter/.hermes/plugins/hunt-launcher/plugin.yaml.v1.0.0
/home/hunter/.hermes/plugins/hunt-launcher/__init__.py.v1.0.0
```

Treat configuration backups as sensitive. Before restoring one, diff it against
the current file so unrelated later changes are not lost. After any rollback,
restart the gateway, run `huntctl doctor`, check the plugin catalog, and verify
Telegram behavior.

To disable the custom launcher without deleting it, prefer Hermes' plugin
disable command and restart the gateway. Keep SSH access as the recovery path.

## 16. Known limitations and hardening backlog

1. **No benchmark run yet.** At the verification snapshot, no real hunt existed
   under `/srv/web3-hunter/runs/`.
2. **Authorization is operator-asserted.** URL validation does not prove legal
   permission.
3. **EVM first.** The controller rejects non-EVM manifests; automatic intake
   defaults to Solidity files.
4. **One repository only.** Programs with several repositories require a more
   explicit intake/design decision.
5. **Scope resolution is probabilistic.** It is constrained to primary evidence
   and high confidence but can still be wrong; the archived scope is
   authoritative and the mapping requires human review.
6. **Foundry-centric verification.** Other build systems are not automatically
   verified.
7. **No dependency downloads in sandboxes.** Repositories without vendored or
   cached dependencies may produce incomplete verification.
8. **Scope paths are prompt-enforced inside the mounted checkout.** The generator
   can technically read the checkout beyond the include patterns.
9. **Model aliases are not immutable.** `opus` and `sonnet` may resolve
   differently after provider/tool updates.
10. **No full-run cost budget.** Scope resolution is capped at USD 1.50, but
    confirmation still authorizes a potentially long generator and judge run.
11. **No active Telegram status/stop command.** Notifications and SSH are the
    current operations path.
12. **No automatic Solodit integration.** Duplicate review remains manual.
13. **Prior-art freshness is external maintenance.** The local database may lag
    newly published findings.
14. **Source-only uncertainty remains.** Oracle behavior, deployed configuration,
    governance, integrations, and live liquidity may require separately approved
    validation.
15. **No scheduler.** This is intentional until correctness and noise are
    benchmarked.
16. **Deployment sources are not yet in a maintained ops repository.** The
    `.scratchpad` copy is vulnerable to cleanup and lacks team review history.

### Recommended validation before scaling

Run three controlled evaluations:

1. A known-vulnerable repository/commit with a vulnerability the pipeline should
   rediscover.
2. The patched version of the same repository as a clean control.
3. A representative authorized target in balanced mode with a human measuring
   coverage, runtime, model cost, false positives, judge agreement, and PoC
   reproducibility.

Do not add nightly scheduling until the known bug is detected, the patched
control does not produce an accepted false positive, and the team understands
operating cost and failure recovery.

## 17. Team handoff checklist

Each team member should be able to answer these questions before operating the
system:

- What exact official source authorizes this hunt?
- What repository and full commit will be analyzed?
- Is balanced or deep mode justified by expected value and cost?
- What does `ready_for_human_review` mean?
- What is the difference between a verifier pass, judge pass, and validated bug?
- Where are the run artifacts and logs?
- Why are prior-art matches and Solodit reviews human decisions?
- Which actions are forbidden without new authorization?
- How will the finding be independently reproduced before reporting?
- Who is the human owner of the final disclosure decision?

If any answer is unclear, do not start the hunt.

# Evergreen Web3 Hunter

This server continuously discovers and audits public, source-available Web3 bug-bounty targets.
It performs source-only work, never submits findings, never touches live systems, and never calls
an unexecuted PoC confirmed.

## What runs

```mermaid
flowchart TD
  D[Daily official-platform discovery] --> E{Eligibility gate}
  E -->|deposit, stake, paid, private, no source| X[Skip and retain reason]
  E -->|public source and no deposit| Q[(Persistent priority queue)]
  H[(Audit history: repo + commit + scope hash)] --> Q
  Q --> S[Pre-audit skill scout]
  S -->|trusted publisher and reputation threshold| I[Install for Claude, Codex, Hermes]
  S -->|unknown source| T[Telegram approval]
  S --> R{Language adapter}
  R -->|Solidity| F[Existing Foundry hunt + Goal workflow]
  R -->|Rust| RU[Rust component static campaign]
  R -->|C/C++| C[C/C++ component static campaign]
  R -->|Go| G[Go component static campaign]
  F --> J[Independent judges]
  RU --> J
  C --> J
  G --> J
  J --> P[Checksummed review bundle]
  P --> L[Apple Silicon local build and PoC]
  L --> HR[Human review only]
  HR --> H
  J -->|failure| Q2[Retry twice / resume once / quarantine]
  Q2 -->|immediately| Q
  T -->|approve or reject later| S
```

Only one audit is launched at a time. Rust, C/C++, and Go use bounded component campaigns so the
4 GB server is not asked to build a full L1 client. Their PoCs are packaged for native arm64
verification, with a Docker/devcontainer fallback. Solidity retains the existing offline Foundry
verification workflow.

There is no custom daily spend ceiling. Provider/account daily limits are authoritative. Hermes
tries DeepSeek first, Anthropic second, and ChatGPT/Codex third for capacity-class failures; if
independent judges are unavailable, the run is labeled `pending_judges` and the queue continues.

## Eligibility and ordering

Discovery checks official pages on Immunefi, HackerOne, HackenProof, Sherlock, Cantina, and
Bugcrowd. A program is skipped when submission requires a deposit, stake, bond, token lock, paid
membership, fee, or private invitation. KYC is allowed but labeled. Public source and a clear
source scope are mandatory.

Default priority is Rust, C/C++, Go, then Solidity, adjusted toward consensus, node, and L1 work.
The identity key is program/scope/repository/commit/scoped-file hash. A changed commit is queued as
an update; unchanged completed targets wait 30 days and are considered only after new/updated work.

## Goal and review method

Each run has one bounded, observable goal. It starts from attacker-controlled inputs, records
attempts and counterevidence, and must either produce a deterministic PoC/control pair or preserve
the exact reason it is blocked. Coverage is not treated as proof of safety. Generators do not see
the historical findings database. Independent judges review candidates before the human handoff.

For non-EVM runs, the server verdict can only be `reject`, `pending_judges`, or
`pending_local_verification`. Local compilation and PoC execution are required before reporting.

## Skills

Every new target runs the `find-skills` scout. Skills from the configured trusted publishers are
auto-installed only when they pass the minimum install/star thresholds. Unknown publishers are
sent to Telegram and the audit continues with the baseline bundle. The baseline includes
`crypto-hunt`, Rust/C review, constant-time analysis/testing, zeroization, Wycheproof,
spec-to-code, supply-chain review, protocol diagrams, and test-vector generation.

Change the scout frequency or trust policy in `/srv/web3-hunter/config/evergreen.json`.

## Telegram commands

- `/hunt <official-scope-url>`: prepare a one-off Solidity/EVM hunt, then confirm it.
- `/hunt_add <official-scope-url>`: add an official program to the evergreen queue; the resolver
  finds the authorized repository and files.
- `/hunt_queue`, `/hunt_history`, `/hunt_status [request-id]`: inspect work.
- `/hunt_pause`, `/hunt_resume`: stop/start new launches; pause does not kill the active run.
- `/hunt_reply <request-id> <instruction>`: steer the active legacy generator.
- `/hunt_retry <request-id> <instruction>`: requeue a failed evergreen target with guidance.
- `/hunt_skip <request-id>`: keep it quarantined and continue.
- `/hunt_disable_target <request-id>`: disable the target.
- `/hunt_skill_approve <token>`, `/hunt_skill_reject <token>`: decide unknown skill sources.
- `/hunt_package <request-id>`: create or locate a local review bundle.

Telegram sends immediate messages only for actionable failures, skill approvals, and disk pauses;
routine state is summarized in a daily digest.

## SSH operation

```sh
ssh root@95.217.132.91
huntctl queue
huntctl history
huntctl status
huntctl add https://official-platform.example/program/scope
huntctl pause
huntctl resume
```

Service control:

```sh
systemctl status web3-hunt-evergreen.timer web3-hunt-discovery.timer --no-pager
systemctl restart web3-hunt-evergreen.timer
systemctl start web3-hunt-evergreen.service
journalctl -u web3-hunt-evergreen.service -n 100 --no-pager
```

The relevant services are persistent timer/service pairs, not dated units such as
`web3-hunt-0x-20261021.service`. Individual audits are transient user units named
`web3-hunt-<request-id>.service` and may disappear after collection; request JSON and run artifacts
are the durable record.

## Download and verify locally

The helper defaults to `~/Desktop/hunt-reviews` and accepts another destination:

```sh
~/Desktop/hunt-reviews/hunt-sync
~/Desktop/hunt-reviews/hunt-sync list
~/Desktop/hunt-reviews/hunt-sync list --all
~/Desktop/hunt-reviews/hunt-sync get <request-id>
~/Desktop/hunt-reviews/hunt-sync get <request-id> /another/path
```

With no arguments it refreshes `AUDIT-HISTORY.md`, `NEXT-TARGETS.md`, and the skill lock snapshot,
then lists every ready or verification-failed project/component. `list --all` also shows failed and
quarantined runs that still have workspaces. With `get` and a request ID,
it creates the server bundle, downloads its SHA-256 receipt, verifies it, checks the archive, and
extracts it. Read `BUNDLE-RECEIPT.json` and `audit-output/LOCAL_VERIFICATION.md`; then build on the
pinned commit and record native arm64 or container output in `audit-output/LOCAL-RESULTS.md`.

## Retention and disk protection

History, manifests, findings, judge output, PoCs, receipts, and compact bundles are retained.
Rebuildable caches are pruned after packaging. Rejected workspaces are retained 14 days and failed
workspaces 7 days. Candidate/PoC workspaces are effectively indefinite until explicit archival.
Telegram warns below 8 GiB free; new launches pause below 5 GiB.

## Configuration and state

- Controller: `/srv/web3-hunter/bin/hunt_evergreen.py`
- Non-EVM runner: `/srv/web3-hunter/bin/hunt_l1_static.py`
- Policy: `/srv/web3-hunter/config/evergreen.json`
- Database: `/srv/web3-hunter/state/evergreen.sqlite3`
- Durable requests: `/srv/web3-hunter/requests/`
- Runs: `/srv/web3-hunter/runs/`
- Bundles and indexes: `/srv/web3-hunter/exports/`
- Telegram plugin: `/home/hunter/.hermes/plugins/hunt-launcher/__init__.py`
- Team guide: `/srv/web3-hunter/EVERGREEN-WEB3-HUNTER.md`

To modify policy, edit the JSON, validate it with `python3 -m json.tool`, and run
`systemctl start web3-hunt-evergreen.service`. To modify Python or the Telegram plugin, compile it
with `python3 -m py_compile` first. Restart `hermes-gateway.service` only after plugin changes.

No result is ready for a bounty report until a human confirms scope, impact, novelty, reproducible
PoC/control output, and the platform's current submission requirements.

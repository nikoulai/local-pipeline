# Run the Web3 hunt pipeline locally on macOS

This is the server's source-audit workflow adapted for Apple Silicon/macOS. It keeps scope resolution, target history, goal/threat-model generation, DeepSeek planning and audit workers, independent Daybreak review, offline Foundry verification, neutral judges, run packaging, and a sequential queue. It does not submit reports or contact bounty platforms.

The pipeline no longer depends on the Hermes agent. The primary generator (and all DeepSeek workers, the goal judge, and the Cloudflare critics) run through a **configurable agent runner**: OpenCode (`opencode run`, the default), Claude Code (`claude -p`), or Codex (`codex exec`).

## Install once

1. Install Homebrew dependencies: `brew install python@3.12 git podman node` and keep the existing Claude Code and Codex CLI logins; this package never copies their auth files.
2. Make sure the runner you want is installed and logged in / configured:
   - **OpenCode** (default): `opencode` on PATH (usually `~/.opencode/bin/opencode`). Model routing lives in its own config (`~/.config/opencode/opencode.jsonc`); the pipeline passes `--model provider/model` from `HUNT_GENERATOR_PROVIDER`/`HUNT_GENERATOR_MODEL`.
   - **Claude Code**: `claude` on PATH with an existing login.
   - **Codex**: `codex` on PATH with an existing login.
   - Select the runner with `HUNT_AGENT_RUNNER` (default `opencode`); the goal judge can use a different runner/model via `HUNT_GOAL_JUDGE_RUNNER`, `HUNT_GOAL_JUDGE_MODEL`, `HUNT_GOAL_JUDGE_PROVIDER`.
   Claude CLI is still required for scope resolution and Codex CLI with `cli_daybreak` for the independent Daybreak phase. `local-hunt doctor` explains missing prerequisites.
3. Start the isolated Podman VM: `podman machine init --cpus 4 --memory 8192 --disk-size 80` (first time), then `podman machine start`.
4. Build/load the offline verifier image: `podman build --platform linux/amd64 -f images/Containerfile.foundry-local -t localhost/web3-hunter-foundry:1.0.2 .`. It uses the pinned official Foundry 1.8.5 image and downloads checksummed solc binaries during the image build. On Apple Silicon, Podman uses amd64 emulation for verification. Do not use an untrusted target's build scripts on the host.
5. Run `./setup-local.sh`. It initializes state, copies vendored skills into `HUNT_SKILLS_ROOT` (default `~/.config/opencode/skills/` — point it at `~/.claude/skills/` if you run Claude), installs the pinned audit-findings MCP dependency into the workflow's private venv, and creates a dedicated read-only Codex profile. The profile references your existing `~/.codex/auth.json` by symlink; it does not copy credentials or alter your normal Codex config. Their upstream pins/attribution are listed in `VENDORED-SKILLS.md`.

The workflow is source-only. The scope URL is the authorization boundary; only public source code matching mechanically checked scope paths is analyzed. No RPC, wallet, signing, live transaction, or automatic submission is performed.

## Use

```bash
./local-hunt doctor
./local-hunt adapters
./local-hunt run 'https://official-bounty-scope-url'
./local-hunt latest
```

To audit a repository already checked out on this Mac, use its Git worktree root:

```bash
./local-hunt run-local /absolute/path/to/repository
./local-hunt run-local --deep /absolute/path/to/repository
```

`run-local` analyzes the committed `HEAD`, not arbitrary working-directory bytes. It fails
closed if the path is not the worktree root, the worktree has tracked or untracked changes,
or a tracked symlink escapes the repository. The controller records the original commit and
tree hash, fetches that exact commit through Git's local transport into the isolated run
directory, and verifies both hashes before analysis. The host path is redacted from model-visible
manifests, and public vulnerability-history lookup is disabled for local snapshots.

Use `--adapter evm-foundry`, `--adapter chia-node`, or `--adapter generic-source` to override
adapter selection. Foundry is selected automatically when a tracked `foundry.toml` exists;
otherwise the generic adapter is used. Narrow scope with repeatable `--include` and `--exclude`:

```bash
./local-hunt run-local /path/to/repository \
  --include 'src/**' --exclude 'src/generated/**'
```

For sequential, always-on hunting, initialize the queue and add authorized targets:

```bash
./bin/hunt_evergreen.py init
./bin/hunt_evergreen.py add 'https://official-bounty-scope-url' --name 'Program'
./hunt-queue
```

The queue processes one target at a time, records project/commit history, and advances after terminal outcomes. Inspect with `bin/hunt_evergreen.py queue`, `history`, and `downloadable`; pause with `pause` and resume with `resume`. Keep the Mac awake while `hunt-queue` runs. Logs and alerts go to `~/.local/share/web3-hunter/logs/` and `notifications.log`.

## Runner configuration

All runner-related settings are environment variables (see `local.env.example`):

| Variable | Default | Meaning |
|---|---|---|
| `HUNT_AGENT_RUNNER` | `opencode` | Runner for the generator, DeepSeek workers, planners, and Cloudflare critics: `opencode`, `claude`, or `codex` |
| `OPENCODE_BIN` / `CLAUDE_BIN` / `CODEX_BIN` | found on PATH | Absolute path to each CLI |
| `HUNT_GENERATOR_MODEL` | `deepseek-v4-pro` | Model for the main generator (for OpenCode it is passed as `provider/model`) |
| `HUNT_GENERATOR_PROVIDER` | `deepseek` | Provider prefix used by the OpenCode runner |
| `HUNT_ATTACK_AGENT_MODEL` / `HUNT_ATTACK_AGENT_PROVIDER` | `deepseek-v4-pro` / `deepseek` | Model/provider for planners, lane workers, and critics |
| `HUNT_GOAL_JUDGE_RUNNER` / `HUNT_GOAL_JUDGE_MODEL` / `HUNT_GOAL_JUDGE_PROVIDER` | generator defaults | Goal-judge runner/model/provider |
| `HUNT_QUESTION_ARCHITECT_RUNNER` / `HUNT_QUESTION_ARCHITECT_MODEL` / `HUNT_QUESTION_ARCHITECT_PROVIDER` | default runner, `deepseek-v4-pro` / `deepseek` | Strong question architect for 1–5 protocol-fatal invariants |
| `HUNT_QUESTION_DECOMPOSER_RUNNER` / `HUNT_QUESTION_DECOMPOSER_MODEL` / `HUNT_QUESTION_DECOMPOSER_PROVIDER` | default runner, `glm-5.3-flash:cloud` / `ollama` | Cheaper accepted-assumption decomposer |
| `HUNT_QUESTION_CRITIC_RUNNER` / `HUNT_QUESTION_CRITIC_MODEL` / `HUNT_QUESTION_CRITIC_PROVIDER` | default runner, `deepseek-v4-pro` / `deepseek` | Fresh independent question critic |
| `HUNT_GOAL_ARCHITECT_RUNNER` / `HUNT_GOAL_ARCHITECT_MODEL` / `HUNT_GOAL_ARCHITECT_PROVIDER` | default runner and question architect model/provider | Strong agent that drafts 1–5 bounded outcome candidates when no operator goal exists |
| `HUNT_GOAL_CRITIC_RUNNER` / `HUNT_GOAL_CRITIC_MODEL` / `HUNT_GOAL_CRITIC_PROVIDER` | default runner and question critic model/provider | Fresh independent goal critic; selection remains deterministic and uses one existing generator lane |
| `HUNT_JUDGE_RUNNER` / `HUNT_JUDGE_MODEL` | `claude` / `gpt-6-sol` | Finding Judges A/B runner: `claude` (Claude CLI) or `codex_daybreak` (fresh, read-only Codex Daybreak Blue session per judge) and the judge model |
| `HUNT_SKILLS_ROOT` | `~/.config/opencode/skills` | Where `setup-local.sh` installs the vendored skills |
| `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` | unset | Optional Telegram notifications via the Bot API; otherwise everything is logged locally |

The goal loop is controller-owned: after every generator turn, a fresh neutral judge session (same runner by default) votes `done`, `continue`, or `blocked`. `continue` resumes the same generator session; the loop is bounded by the goal's turn budget (default 4) and a 2-hour total budget, and fails closed unless the judge returns `done`. Verdict history lands in `artifacts/generator-goal.json`.

On a clean installation, `setup-local.sh` installs `hunt-questions`, `hunt-goal`,
`hunt-workflow`, `define-goal`, and `goal-prompt` from this repository's
`vendor/server-skills/`;
no pre-existing user skill directory is required. Unless a manifest already supplies
`security_goal`, the automatic goal pre-stage selects one validated prompt with
no human gate and records the remaining candidates as deferrals. Set
`"goal_program": {"enabled": false}` in a reviewed manifest to retain the
legacy multi-slice generator objective.

## Outputs and controls

All state, checkouts, audit artifacts, bundles, and history stay under `~/.local/share/web3-hunter/` by default. Override via `WEB3_HUNTER_ROOT`. Each run records its exact commit and scope. A candidate is not a confirmed finding until deterministic/local verification and both independent judges pass. The final state is `ready_for_human_review`; inspect `audit-output/FINDINGS.md`, `audit-tests/`, `_judge/`, and the run manifest. Review program exclusions and duplicate/known-issue rules yourself before considering a report.

Third-party skills are pinned or manually reviewed. Automatic skill discovery is configured to auto-install only from the explicit trusted-publisher allowlist; untrusted recommendations are logged for operator decision. Do not approve a skill merely because an LLM recommends it.

## Local limitations and model choice

Mac local mode is source-compatible but distinct from the Linux service. OpenCode/Claude/Codex CLI versions, the Podman VM, and the pinned Foundry container image are prerequisites. The laptop needs several GB of image storage and must stay awake during runs. Local notifications are log/stdout based unless Telegram is configured above. The server's Telegram bot, systemd service, queue database, and credentials are not copied. The run queue starts only after explicit setup and command execution.

Unlike the server's Hermes sandbox, the local host runners have no Docker sandbox: the agent processes run directly on your Mac with normal network access. The prompts still forbid network/RPC/wallet/live-chain use and the Codex Daybreak profile keeps its credential-denying sandbox, but host-runner isolation is by prompt and permissions, not a networkless container. Only run authorized scopes you trust.

The LLM workflow uses the server's configured model routing. API keys belong in each runner's private config (OpenCode `~/.config/opencode/`, Claude `~/.claude/`, Codex `~/.codex/`), never in this package or source control. Existing Claude/Codex logins are used as their CLIs provide; no credentials are copied or printed.

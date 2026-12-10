# Live server runtime snapshot

Pulled from `root@95.217.132.91` on 2026-11-05 for local pipeline
integration. This directory preserves the server-native files without replacing
the Mac-adapted files under the repository's top-level `bin/` directory.

## Controller and verification sources

- `bin/hunt_evergreen.py` comes from `/srv/web3-hunter/bin/hunt_evergreen.py`.
- `bin/hunt_l1_static.py` comes from `/srv/web3-hunter/bin/hunt_l1_static.py`.
- `bin/huntctl.py` comes from `/srv/web3-hunter/bin/huntctl.py` and contains the
  Hermes invocation layer, generator orchestration, and verifier implementation.
- `bin/hunt_adapters/` contains the adapter contract used by `huntctl.py`.
- `config/evergreen.json` is the matching controller policy.

The main verifier integration points are `run_offline_verifier()` and
`run_adapter_verifier()` in `bin/huntctl.py`. Hermes calls are issued by
`run_generator()` and the planner, attack-lane, integration, and main-hunt call
sites in that same file.

## Hermes sources

- `hermes/hermes_cli/oneshot.py` is the locally modified headless goal bridge
  referenced by `HERMES_ONESHOT` in `huntctl.py`.
- `hermes/agent/oneshot.py` is its agent-side companion.
- `hermes/plugins/hunt-launcher/` is the active Telegram launcher integration.
- `hermes/skills/hunt/` is the complete live hunt skill, including
  `references/EVIDENCE-FIRST-WEB3.md`.

No credential files, `.env` files, run state, or server databases are included.

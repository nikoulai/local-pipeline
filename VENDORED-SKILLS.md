# Vendored workflow skills

These are copied from the server's installed skill set for portable local use. Preserve each skill's own license and attribution.

- `hunt`: local orchestration / security hunt workflow, including the portable
  typed `CLAIMS.json` promotion contract and its references
- `hunt-source`: language-neutral orchestration for mapped non-EVM and mixed
  codebases; it shares the evidence ledger contract and selects project tools
  from the controller's source-derived plan
- `evm-accounting-hunt`
- `x-ray`
- `define-goal`
- `goal-prompt`
- `solidity-auditor`
- `fizz`
- `raptor-loop-hunt`
- `security-audit`
- `find-skills`
- `hunt-questions`: creates and reviews the typed protocol-fatal question
  program, while keeping architect, critic, and decomposer contexts isolated and
  leaving validation, scheduling, and receipts to the deterministic controller.
- `hunt-goal`: drafts and hands off goal-mode objectives for one specific pipeline
  task (lane hunt, lead verification, coverage closure, replay fixture/campaign),
  in-repo at `vendor/server-skills/hunt-goal/` with task recipes under
  `references/goal-recipes.md`
- `hunt-workflow`: maps the same typed goal and evidence contract onto a live core
  Workflow tool when its schema is available, otherwise hands off to `huntctl`
  without simulating a tool call. Its model-routing reference documents runner
  compatibility and structured blockers.

`solidity-auditor` and `find-skills` were copied from this Mac's existing `~/.agents/skills/` installation because those entries were absent from the server's agent skill directory.

The workflow's pinned Cloudflare security-audit revision is `c1c8a8c1471069fb0e188eeaff69b8e8db6564a8`; check `hunt/SKILL.md` and the vendored license notices for upstream sources. Skills are inert prompt/tooling files until an LLM loads them.

`hunt`, `hunt-source`, `hunt-questions`, `hunt-goal`, `hunt-workflow`, `define-goal`, and `goal-prompt`
are source dependencies of the automatic question/goal programs, not assumed
user-global installations. Their complete skill packages live
under `vendor/server-skills/`; `setup-local.sh` copies every package in that directory
to `HUNT_SKILLS_ROOT`, and `deploy-server.sh --apply` copies the workflow and
specialist packages into each configured server runner root.

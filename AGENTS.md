# Agent instructions for local-pipeline

## Question, Goal, and Workflow surfaces

This repository supports three orchestration surfaces with one evidence contract:

- **Question mode:** `QuestionProgram` maps exact source and threat-model surfaces
  into 1–5 protocol-fatal invariants, gives them to a fresh critic, then uses a
  cheaper decomposer to produce absence, bypass, and history-variant questions.
  The deterministic controller owns source/symbol validation, parent DAGs,
  coverage or deferral, deduplication, fixed lane count, and evidence receipts.
  Architect, critic, and decomposer runners are independently configurable.

- **Goal mode:** `GoalProgram` creates 1–5 protocol-fatal candidates, a fresh
  critic reviews them, the controller compiles `/goal` prompts, and exactly one
  candidate uses the existing generator lane. Existing operator-supplied
  `security_goal` manifests bypass automatic generation.
- **Workflow harness:** use a live core `Workflow` tool only when its callable
  schema is visible in the current session. Inspect that schema before the first
  call. Never invent a tool name, arguments, model field, or success receipt. If
  the tool is absent, use `huntctl` locally or produce a typed workflow plan; do
  not pretend a Workflow call occurred.
- **Claim promotion:** `ClaimProgram` deterministically separates a confirmed
  source mechanism from an eligible finding. It binds conjunctive question
  receipts, attacker control, target equivalence, production reachability,
  impact/economics, official scope, and distinct exploit/control tests. Model
  agreement cannot override a failed or unknown gate.

For either surface, orchestration output is planning provenance, not security
evidence. Findings still require raw-source re-derivation, deterministic local
PoC plus control, workflow validation, the offline verifier, and independent
finding judges.

## Model routing

All new LLM calls must receive an explicit role, runner, model, and provider from
configuration and record the resolved values in a usage or phase receipt. Keep
defaults, but do not hardcode a user-selected model into prompts or artifacts.

- OpenCode accepts `provider/model` and is the mixed-provider route.
- Claude accepts Claude/Anthropic model identifiers; its runner does not use a
  separate provider argument.
- Codex accepts models supported by its configured Codex/OpenAI provider; this
  pipeline does not currently pass an arbitrary `model_provider` override.
- A host `Workflow` tool controls its own model contract. Pass a model only when
  the live schema supports it; otherwise omit it and record the host-selected
  model when the receipt exposes one.

Never silently fall back to another model. An unavailable runner/model/provider
is a structured blocker.

## Portable skills

Question, goal, and workflow instructions must ship under `vendor/server-skills/`; never
depend on a user's pre-existing global skill directory. `setup-local.sh` installs
all vendored skills. Server deployment must copy `hunt`, `hunt-source`, `hunt-questions`, `hunt-goal`,
`hunt-workflow`, `define-goal`, and `goal-prompt` into every configured runner root.

## Verification

Run these checks after goal/workflow or model-routing changes:

```bash
python3 -m unittest discover -s tests
python3 -m py_compile bin/hunt_goals.py bin/goal_program.py bin/claim_program.py bin/submission_readiness.py bin/huntctl.py
bash -n setup-local.sh deploy-server.sh local-hunt
git diff --check
```

Do not weaken or edit checks to obtain a pass.

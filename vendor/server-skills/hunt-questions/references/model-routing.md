# Question role model routing

Each role has an independent runner, model, and provider. Resolve these before the
call and record the resolved triple in the phase usage and question-program receipt.

| Role | Runner | Model | Provider |
|---|---|---|---|
| Architect | `HUNT_QUESTION_ARCHITECT_RUNNER` | `HUNT_QUESTION_ARCHITECT_MODEL` | `HUNT_QUESTION_ARCHITECT_PROVIDER` |
| Decomposer | `HUNT_QUESTION_DECOMPOSER_RUNNER` | `HUNT_QUESTION_DECOMPOSER_MODEL` | `HUNT_QUESTION_DECOMPOSER_PROVIDER` |
| Critic | `HUNT_QUESTION_CRITIC_RUNNER` | `HUNT_QUESTION_CRITIC_MODEL` | `HUNT_QUESTION_CRITIC_PROVIDER` |

`HUNT_QUESTION_MODEL` and `HUNT_QUESTION_PROVIDER` are legacy architect-only
overrides. They do not change the decomposer or critic.

- OpenCode accepts `provider/model` and is the mixed-provider route.
- Claude accepts supported Claude/Anthropic model identifiers; its CLI does not
  consume a separate provider argument.
- Codex accepts models exposed by its configured Codex/OpenAI provider. This
  pipeline does not claim arbitrary provider support through the Codex runner.
- A host Workflow tool owns its own model contract. Pass a model only when its live
  schema exposes that field; otherwise omit it and record a host-selected model only
  when the receipt provides one.

Never silently substitute a runner, model, or provider. Return a structured blocker
when a configured combination is unavailable.

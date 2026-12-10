# Model routing

The pipeline separates the **role** doing work from the **runner** that invokes a
model. Configure both; never infer provider compatibility from a model string.

## Runner compatibility

| Runner | Model input | Provider behavior | Portable use |
|---|---|---|---|
| `opencode` | `--model provider/model` | Uses the configured provider prefix | Mixed-provider route when OpenCode has that provider configured |
| `claude` | `--model <claude model>` | Provider is Anthropic; pipeline provider fields do not change it | Claude aliases and models supported by the installed Claude CLI |
| `codex` | `--model <codex model>` | Uses the Codex/OpenAI configuration; arbitrary provider override is not passed by this pipeline | Models supported by the installed Codex CLI/configuration |
| core `Workflow` | Live schema only | Host-defined | Pass model/provider only if the current tool schema exposes and documents them |

## Goal roles

The automatic goal subsystem has separate model/provider settings:

- `HUNT_GOAL_ARCHITECT_MODEL` / `HUNT_GOAL_ARCHITECT_PROVIDER`
- `HUNT_GOAL_CRITIC_MODEL` / `HUNT_GOAL_CRITIC_PROVIDER`
- `HUNT_GOAL_JUDGE_MODEL` / `HUNT_GOAL_JUDGE_PROVIDER`
- `HUNT_GENERATOR_MODEL` / `HUNT_GENERATOR_PROVIDER`

`HUNT_AGENT_RUNNER` selects the default runner. Goal creation can override it with
`HUNT_GOAL_ARCHITECT_RUNNER` and `HUNT_GOAL_CRITIC_RUNNER`;
`HUNT_GOAL_JUDGE_RUNNER` can use another runner for the execution judge. Question
architect, decomposer, and critic roles have their corresponding
`HUNT_QUESTION_*` variables.

The model variables are parameterized strings, but successful use still requires:

1. the selected runner to recognize the model;
2. provider credentials/configuration to exist;
3. the model to support the required tool and structured-output behavior; and
4. the run to remain within the controller's evidence and sandbox contracts.

If any condition fails, record a blocker. Do not silently substitute a cheaper or
available model because that invalidates paired evaluation and provenance.

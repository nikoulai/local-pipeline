---
name: hunt-workflow
description: Build or run a typed local-pipeline security workflow through the host Workflow tool when its live schema is available, otherwise produce or execute the equivalent local huntctl plan. Use for Workflow-tool orchestration, multi-stage goal execution, or portable workflow handoffs; not for ordinary one-step shell commands.
---

# Hunt Workflow

Coordinate the pipeline's existing typed stages without changing audit breadth,
lane count, authorization, or evidence standards.

## Select the execution surface

1. Check the current tool registry for the core `Workflow` tool and inspect its
   exact callable schema. A UI label or model claim that the tool exists is not a
   schema.
2. When callable, map the typed plan only to fields the schema actually exposes.
   Do not guess model, agent, retry, artifact, or completion parameters.
3. When unavailable, use `huntctl` for execution or emit the workflow plan and
   exact blocker. Never simulate a successful Workflow invocation.

The host tool is an orchestration mechanism, not proof that any stage succeeded.
Preserve native receipts and validate the resulting repository artifacts.

## Build the plan

Read the approved manifest, `THREAT_MODEL.md`, `COMPONENTS.md`, the accepted
question catalog and schedule, and `GOAL_PROGRAM.json`. Use this bounded sequence:

1. Verify the pinned repository, mapped scope, authorization, and immutable input
   digests.
2. Use the accepted GoalProgram schedule. Dispatch exactly its one selected goal;
   keep every other candidate as its existing structured deferral.
3. Give the worker only the selected goal, mapped source, threat model, accepted
   question provenance, adapter contract, and permitted local tools.
4. Record the resolved runner/model/provider, session identity, usage, tool
   receipt, and terminal state.
5. Accept `done` only after the controller's deterministic workflow validator and
   verifier succeed. Model agreement is not validation.
6. Keep publication fail-closed after `done`: a passing worker/verifier/judge workflow
   is only ready for human review. Never recommend submission, payment, gist publication,
   or a disclosure package unless the controller's later `submission-check` receipt lists
   the exact claim in `ready_claims` after integrated-PoC, non-intended-impact,
   duplicate/known-issue, kill-review, and fee-approval gates all pass.

Do not add an open-ended worker, retry on a different model silently, merge
deferred goals, or broaden source scope to make the workflow complete.

## Models

Read [model routing](references/model-routing.md) whenever the user asks to select,
replace, or mix models/providers. Treat role configuration and Workflow-host
configuration as separate layers. A model supported by one runner is not thereby
supported by another runner or by the core Workflow tool.

## Outcome

Return the Workflow receipt when callable, plus paths to the immutable plan,
selected goal, goal log, verifier output, submission-readiness receipt, and any
structured blocker. When only a plan can be produced, say explicitly that it was not
executed. Never infer submission readiness from workflow completion.

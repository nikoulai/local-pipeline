# Web3 Hunter adapter contract

This document defines the boundary between the reusable audit orchestration core
and product/language-specific execution.

## Core responsibilities

The core remains responsible for authorization, scope provenance, commit pinning,
run locking, request state, Telegram control, isolated model sessions, goal-loop
supervision, evidence-ledger validation, neutral judging, prior-art lookup, and the
final human-review boundary. An adapter cannot weaken or replace these controls.

## Adapter responsibilities

An adapter declares:

- a stable ID, target chain/product family, languages, and source suffixes;
- safe default include and exclude patterns;
- project-root discovery before dependency acquisition;
- expected build framework and deterministic verifier ID;
- dependency, build, and PoC commands;
- the skills used for discovery, attack lanes, balanced mode, and deep mode;
- target terminology injected into model prompts.

The selected immutable receipt is written to `artifacts/adapter.json`. The
verifier must return the normalized core fields `build`, `poc_tests`, `result`,
and `limits`, plus `adapter_id` and `verifier_id`. This keeps judge and status
handling stable while implementations differ.

## Installed adapter

`evm-foundry` supports source-only Solidity/EVM projects with Foundry. It selects
the repository root or the shallowest non-vendored `foundry.toml`, prepares HTTPS
submodules, script-disabled npm packages, and Soldeer dependencies, then builds and
runs `audit-tests/` inside the pinned networkless Foundry container.

Legacy manifests whose `chain` is `evm` and which lack an `adapter` field are
resolved to `evm-foundry`. New manifests must write the explicit adapter ID.

## Adding the next adapter

1. Add a module under `hunt_adapters/` and register it in
   `hunt_adapters/__init__.py`.
2. Define strict manifest compatibility and deterministic project-root selection.
3. Provide dependency preparation that does not run repository lifecycle scripts
   and records hashes/versions before the analysis sandbox is made networkless.
4. Provide a pinned, resource-limited verifier and normalized evidence result.
5. Add target-specific scope mapping, prompts, common bug-class priors, skills,
   test harness conventions, and judge evidence language. Do not reuse Solidity
   terms merely because the core already supports them.
6. Add vulnerable/fixed benchmark fixtures and require both positive detection and
   false-positive rejection before registering the adapter as production-ready.
7. Add doctor checks, controller tests, and a no-target smoke test.

Likely next adapters are `rust-cargo`, `typescript-node`, `solana-anchor`, and a
backend/API adapter. They are deliberately not pre-registered: a name in the
registry means the complete build, PoC, and verification contract is operational.

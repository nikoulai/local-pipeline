# Stage 11 — Offline verification and mechanical validation

Both run in the controller, not in a model. They are the only sources of reproduction evidence.

## 11a. Offline verifier

- Compiles the project: `forge build`.
- Runs the generator's PoCs with **`FOUNDRY_TEST=audit-tests forge test`** — a plain `forge test` skips `audit-tests/`, so PoC evidence would never execute.
- Runs inside the pinned checkout, air-gapped: submodules, npm deps (`--ignore-scripts`) and common `solc` versions were prefetched before the generator stage.
- Records per-PoC pass/fail in `artifacts/poc-results.json`, the full log in `artifacts/verifier.log`, and a workspace diff summary in `artifacts/workspace-changes.txt`.
- Stamps adapter/verifier IDs into `artifacts/snapshot.json` and `artifacts/verifier.json`.

A generator claim of successful reproduction is **false** unless a named PoC test shows the asserted result here.

## 11b. Deterministic workflow validator

Checks, before any judging:
- the append-only ledgers `COVERAGE.jsonl`, `APPROACHES.jsonl`, `LEADS.jsonl` parse, with planned-to-terminal counts;
- the component map and `CLOSEOUT.md` exist and are consistent;
- production source is unchanged;
- immutable context hashes still match.

It **preserves `blocked`, `partial`, and uncovered work as gaps instead of negative results.**

## Fail-closed

- A malformed or unfinished handoff holds the automated gate — `workflow_validation` failure cannot be accepted by a judge.
- A generator-side compiler limitation is a recorded handoff limitation; it is never permission to omit PoC source or to call a candidate confirmed.
- A PoC that only passes outside `audit-tests/` is not verified.

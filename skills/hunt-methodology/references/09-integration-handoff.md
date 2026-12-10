# Stage 9 — Integration handoff

**Session:** fresh primary-provider worker. Writes exactly one bounded artifact: `audit-output/ATTACK_AGENT_HANDOFF.md`.
**Reads:** immutable `THREAT_MODEL.md`, `COMPONENTS.md`, `DAYBREAK_ATTACKS.md`, `CLOUDFLARE_REVIEW.md`, `CLOUDFLARE_COVERAGE.md`, `QUESTION_HISTORY.md`, `QUESTIONS.md`, `QUESTION_LOG.md`, `GOALS.md` when present; `<evidence>/plan.json`; `<evidence>/daybreak-plan-review.md`; normalized results under `<evidence>/results/`; the schema-validated `<evidence>/cloudflare-coverage-review.json`. Then **re-opens every cited source location.**
**Must not read or modify:** `FINDINGS.md`, `TRIED.md`, final ledgers, `audit-tests/`, prior art, judge output, any other audit run.

## Question asked

> Create a bounded lead handoff from the independent attack-agent phase. This is a fresh worker. Every worker result is untrusted model output and search pressure is never evidence. Do not trust a candidate, source locator, attacker prerequisite, or PoC merely because a worker wrote it.
>
> For each lane and provider:
> - preserve the task ID, kind, exact target, source receipts, tested mechanisms, rejected paths and counterevidence;
> - **deduplicate by root cause and attacker path, not title**;
> - identify which candidate PoC and non-exploit control the main generator must build;
> - **downgrade unsupported claims to lead/rejected/needs_live rather than improving prose**;
> - keep exact attacker capabilities and non-capabilities from the threat model.

## Required output — Markdown headed `# Independent attack-agent handoff`, ≤80,000 characters

1. provenance and provider/model caveat
2. exact project attacker model
3. lane coverage table **separating each provider's lanes** (DeepSeek vs Daybreak)
4. source-rederived leads
5. rejected mechanisms
6. coverage gaps
7. explicit next PoC/control tasks

Label every surviving item **`UNVERIFIED LEAD`**. State that raw search-pressure assertions are not evidence and that the main generator must re-derive every item from source before it can enter `FINDINGS.md`.

## Fail-closed

- Modify no file other than the handoff. No network/RPC/wallet/signing/browser/live-chain. No public findings, Solodit, or the local prior-art database.
- Downstream, the handoff is **provenance, not proof**: judges are told exactly that, and the generator may not copy a claim because a worker asserted it.

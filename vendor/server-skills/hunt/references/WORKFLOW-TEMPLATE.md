# Needle+Goal vulnerability-hunting workflow (template)

Combines:
- "Needle in the Haystack" (devansh.bearblog.dev) — minimal persistent scaffolding,
  thin-slice threat-modeled exploration, don't trust the model's own claim.
- Trail of Bits "How we use /goal to find bugs in Patch the Planet" — outcome-only
  goals, one outcome per agent, two-judge confirm gate, orchestrated fan-out.
- mdpsec's public bug-bounty prompt pack — explicit phase handoffs, append-only
  coverage/evidence state, blocked-vs-negative discipline, strict triage, and
  root-cause duplicate convergence. The Web3 adaptation is defined in
  `EVIDENCE-FIRST-WEB3.md`.

Core principle: "If your scaffolding becomes the haystack, the vulnerability becomes
the needle." Threat modeling is the one piece of scaffolding that earns its keep —
everything else stays thin and disposable.

### Installed server execution

The installed path separates discovery, adversarial search, synthesis, and
judging. A project-specific `THREAT_MODEL.md` and `COMPONENTS.md` are frozen
first. A controller planner then creates project-derived lanes for selected
external functions, validation gates, modules, attack surfaces, and invariants.
Each lane receives a fresh DeepSeek session followed by two continuations of
that same session: a subtle-path pass and an other-classes pass. A fresh
integration worker emits only an unverified-lead handoff; the main goal worker
must re-derive those leads from source and owns all final ledgers and PoCs.

Inside the main goal worker, a bounded controller-owned goal loop asks an
auxiliary judge for `done`, `continue`, or `blocked` after every turn.
`continue` resumes only that worker's session. Blocked, judge failure, or the
goal-specific turn limit stops fail-closed. Verdict history is stored in
`artifacts/generator-goal.json`, and only `done` may proceed to the deterministic
evidence validator and finding judges.

---

## Phase 0 — Threat model (the only persistent scaffolding, ~<10% of budget)

Produce `THREAT_MODEL.md` and `COMPONENTS.md` for the target:
- Entry points, trust boundaries, attacker model (what the attacker controls and
  does NOT control), high-risk operations.
- Assign every exact mapped source file to a component and record privileged or
  value-changing sinks and cross-component edges.
- Classify the project by its evidenced protocol roles (for example lending,
  vault, router/migrator, oracle, liquidation, bridge, governance, wallet, or
  upgrade/factory). Read `PROJECT-TYPE-ATTACK-PRIORS.md`, retain only common
  bug-class priors whose prerequisites exist in this source, and map each one to
  a constrained actor, concrete boundary/sink, invariant, and evidence paths.
  Record attractive but inapplicable classes as excluded.
- Keep it short and editable. It is read by every later session; it is never
  rewritten mid-run, only extended as findings sharpen it.

Do not load public findings, prior advisories, Solodit, or the local
audit-findings corpus during generation. They belong after independent judging
so they cannot anchor candidate creation.

This is the artifact "/goal" prompts get built from (ToB: "the most effective
resource for /goal bug hunting is a THREAT_MODEL.md file").

## Phase 1 — Slice identification + goal drafting (orchestrator, human-in-loop)

From `THREAT_MODEL.md`, enumerate N independent promising surfaces. A surface
comes from the project's concrete actors, assets, trust boundaries, external
dependencies, state transitions, and invariants—not from a generic bug-class
list. Then use the applicable project-type priors as a recall challenge: attach
them only to already-grounded surfaces and drop any that cannot name project
evidence and an invariant. Add one open-ended roaming goal for promising paths
outside the named surfaces.

Keep two contracts separate:

- The `/goal` completion condition states the invalid project outcome and its
  proof. It does not prescribe reentrancy, rounding, authorization bypass, or
  another expected root cause.
- `ATTACK_PROFILE.md` carries the project-specific bug-class hypotheses and
  generator-only search-pressure frames. It is immutable per worker and is
  omitted from the independent finding judges.

For each slice, draft one `/goal` command (via the `goal-prompt` skill) that:
- States a precise **outcome**, not a method. Spend the tokens on defining done;
  spend almost none on telling the model how to get there.
- Carries the attacker-model/scope boundary from `THREAT_MODEL.md` verbatim, so
  false positives outside scope are cut at the prompt, not the judge.
- Sets the persistence rule explicitly: "no bugs found" is an intermediate
  result, never a completion condition — the run must keep going or escalate,
  not report done-with-nothing.
- Builds in the needle post's adversarial framing, picked per slice as fits:
  - assert a bug exists as an explicit counterfactual search frame, never as evidence
  - ask for a working PoC, not an assessment
  - frame the model as a red-team adversary, not a generic auditor
  - invert the question: "how would you break this?" not "is this secure?"
  - decompose the slice into its invariants, then try to violate each
  - assume the developer made a mistake somewhere in this slice
  - compare the implementation against a relevant known-good reference pattern
  - push "what else?" for 2–3 rounds before closing the slice
- Includes a self-check: have the session red-team its own goal for lazy
  shortcuts, and confirm (e.g. via coverage/read-tracking) it actually read the
  relevant code rather than skipping past it.

Factual anchoring may use only reviewed `KNOWN_LEADS.md` entries. When there is
no applicable known bug, the worker may use the synthetic statement “assume one
hidden bug remains in this surface” solely as search pressure and must never
repeat it as a project fact or finding evidence.

Do not use "find reentrancy," "bypass access control," "drain the protocol," or
"find a Medium" as reusable goal templates. If the threat model reveals a
specific boundary where one of those consequences is plausible, write the goal
around the project-specific invalid outcome and attacker boundary; leave the
root cause and investigation technique open.

Seed the `COVERAGE.jsonl`, `APPROACHES.jsonl`, and `LEADS.jsonl` contracts from
`EVIDENCE-FIRST-WEB3.md`. Every selected test gets a planned event before work.

## Phase 2 — Breadth and isolated execution

Before final goal execution, follow `INDEPENDENT-ATTACK-AGENTS.md`. Derive every
lane from the immutable threat model and component/function inventory. Repeat
the exact project attacker capabilities and non-capabilities in each lane.
Deliberately biased phrases such as “this function is vulnerable” are search
pressure only. Raw lane prompts and results stay outside the repository; only a
bounded source-rechecked handoff reaches the main worker, and neither finding
judge may inspect the biased material.

The controller starts one isolated process/model context per goal. No mutable
state is shared between workers. The only shared inputs are the reviewed threat
model, project goal plan, exact source revision, scope, and known-lead list.
Workers never read another worker's findings or reasoning.

Each session must self-verify before reporting anything up:
- tests, sanitizer builds, fuzzers, static analysis, grep-based invariant
  checks, or local repro — "do not rely on 'the model says it's vulnerable.'"
- A claim with no verification artifact is not a candidate, it's a lead — logged
  but not passed to Phase 3.

Append terminal coverage and lead events immediately. Different mechanisms,
callers, state transitions, consumers, and chains remain independent even when
their titles or vulnerability classes overlap.

## Phase 3 — Closeout and So-What triage

Write `CLOSEOUT.md` from the ledgers. Preserve untested, partial, and blocked
work with exact next tests. Do not equate a missing capability with a negative
result. Promote only leads with a concrete attacker start, obtained
prerequisites, reachable vulnerable action, violated invariant, and material
impact.

## Phase 4 — Mechanical and two-judge confirm gate

Validate the evidence handoff, then run the offline verifier. Every candidate
that clears those checks goes through two independent judges, each a
fresh-context session, neither the generator:
- **Judge A**: confirms this is a genuine security risk, independently
  re-derives the receipts (code path, precondition, scope) rather than trusting
  the generator's narrative.
- **Judge B**: different model/context from Judge A, PoC-focused pass — tries to
  actually trigger it, not just assess plausibility.
- Both must agree → confirmed. Disagreement → back to the Phase 2 slice owner
  for more evidence, or downgraded to "needs-live-validation," never silently
  dropped.

## Phase 5 — Human review + fail-closed submission convergence

- Dedupe against prior art (for example Solodit, public advisories, and the
  local post-judge corpus). Compare root cause, trust boundary, primitive,
  prerequisites, impact path, and remediation rather than title or CWE.
- Check against what the target's maintainers/program actually consider a valid
  disclosure.
- Treat confirmed + new as eligible for human review only. Draft or recommend a
  submission only after `huntctl submission-check` also verifies one integrated
  production-path PoC, non-intended in-scope harm, public known-issue/duplicate
  searches, a resolved independent kill review, and explicit fee approval when needed.
- Append every candidate (confirmed, rejected, needs-live) with receipts to a
  running ledger — reuse the project's existing `FINDINGS.md`/`TRIED.md` format
  if one exists, rather than starting a parallel one.

## Budget guidance (carried from the needle post)

- <10% of tokens: Phase 0 (threat model) + Phase 1 (slice definition/goal drafts)
- 60–80%: Phase 2 (slice execution)
- 20–30%: Phase 3 (verification/judging)

## Instantiating for a concrete target

Only Phase 0 is target-specific work; Phases 1–4 are templated. To run this
against `java-tron`:
- `GOAL.md`'s existing scope/attacker-model section becomes the seed for
  `THREAT_MODEL.md` (it already has most of Phase 0's content — attacker model,
  scope modules, already-covered IDs).
- `FINDINGS.md`/`TRIED.md` continue as the Phase 4 ledger.
- Slices (Phase 1) = the module buckets already used (G1 net, G2 API, G3
  actuator, G4 crypto, R2*/R3* re-examination passes) plus any new variant-search
  slices seeded from upstream security-fix commits already logged in `TRIED.md`.

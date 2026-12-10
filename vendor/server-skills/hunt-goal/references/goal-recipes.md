# Hunt-goal recipes

Five task recipes for `hunt-goal`. Fill every `<...>` from the pipeline artifacts
(never from imagination); if a value cannot be grounded, omit that clause and list
it under `Missing:`.

Every recipe's objective is one line after formatting. The bracketed blocks below
are shown as prose for readability.

---

## A. Lane hunt — drive one question-catalog entry to a verdict

**When:** one question (`<qid>`, e.g. `qi-001`) or one lane (`<lane_id>`) from
`audit-output/QUESTIONS.md` / `artifacts/attack-agent-plan.json` should be pushed
to a source-grounded verdict by an isolated worker.

**Read first:** THREAT_MODEL.md, the QUESTIONS.md entry, the exact enforcement
points it names, mapped source they resolve to.

**Objective:**

> Investigate question <qid> of the authorized source-only audit: "<question text>".
> Establish whether the constrained attacker in audit-output/THREAT_MODEL.md can make
> the security property fail at the enforcement points listed in audit-output/QUESTIONS.md
> for <qid> (<paths:symbols>). Done means: the question is answered with either a
> source-grounded break path (exact call/constraint trace, attacker preconditions, and
> a runnable local falsification test showing the failure, run and output shown) or a
> documented rejection of every hypothesized path with preserved counterevidence —
> an unproven lead, "looks fine" without tested paths, and no-answer are not done;
> if the falsification test cannot run locally, report the exact blocker and the
> attempted setup instead. Read only the catalog entry, the threat model, the mapped
> source, and tests; do not read findings, peer-worker output, ledgers, or prior art;
> source-only, no network/RPC/wallet/web; do not modify production source or the
> catalog; record the answer in <task ledger path>. Stop and report what is preserved
> if blocked, or stop after <N> turns.

**Final evidence:** task ledger entry (`lead` | `rejected`) + falsification-test
location and observed output.

---

## B. Lead verification — re-derive one lead from raw source

**When:** an attack-worker lead (`<lead_id>`) needs the independent re-derivation
the pipeline requires before it can become a candidate (the generator's job; never
trust worker prose).

**Read first:** the lead's claim, the raw source it names, the adapter's PoC rules
(`huntctl doctor` lists the adapter; its contract says where PoCs live, e.g.
`audit-tests/`), the verifier command.

**Objective:**

> Independently re-derive lead <lead_id> from raw source in <repo checkout path>:
> open the claimed enforcement point yourself, re-check the claimed attacker path
> against the threat-model attacker in audit-output/THREAT_MODEL.md, and either
> reproduce it with a safe deterministic PoC under <PoC dir> run with <exact
> verifier command> (run it and show the output) plus a non-exploit control, or
> reject it with exact source counterevidence. Reproduction must show real attacker
> preconditions — assumed access is the most common false positive. Done requires
> the verifier's observed output and the control result in the transcript; the
> worker's original words are not evidence, and weakening/editing the PoC or checks
> is forbidden. If the toolchain is missing, report the exact blocker, never a
> soft pass. Source-only; no network; do not read prior-art output or peer ledgers.
> Stop after <N> turns and preserve attempted sequences if unresolved.

**Final evidence:** PoC file + control + observed verifier output, or the rejection
record with counterevidence.

---

## C. Coverage closure — retire one uncovered surface honestly

**When:** a coverage critic recorded `<unit>` as uncovered/missing and someone must
either cover it or preserve an exact deferred record — never a silent gap.

**Read first:** CLOUDFLARE_COVERAGE.md / the coverage record for `<unit>`, the
component map, THREAT_MODEL.md.

**Objective:**

> Resolve coverage unit <unit> from <coverage record path>: either complete the
> bounded work it names with source-visible evidence (tests run and output shown,
> or reviewed source ranges listed by file:line) or leave an explicit deferred/
> blocked record carrying the reason and the exact next test. "Covered" requires
> evidence in the transcript; marking it clean without work is not done. One unit
> only: do not expand into adjacent surfaces, do not modify the coverage
> architecture, do not touch production source. Stop after <N> turns and preserve
> findings-so-far if blocked.

**Final evidence:** updated coverage record line + the evidence it points to.

---

## D. Replay fixture — add one known-bug fixture and prove it stable

**When:** a new bug family/language/lens should join the replay corpus
(`tests/replay-fixtures/`), so the question architect is continuously measured
against it.

**Read first:** `tests/replay-fixtures/README.md` (authoring rules), an existing
fixture for shape, `bin/hunt_replay.py`.

**Objective:**

> Add a known-bug replay fixture named <name> for the <bug family> family in
> <language>: the pre-fix source slice under tests/replay-fixtures/<name>/workspace/
> with the fix and advisory nowhere in it or its comments, and fixture.json with
> expectations curated per tests/replay-fixtures/README. Done means: fixture
> validation passes via `python3 -m unittest tests.test_hunt_replay -v` (run it,
> show the output) AND a live replay reaches stability at `python3 bin/hunt_replay.py
> --runs <N> --output replay-output tests/replay-fixtures/<name>` printing
> "reproduction=1.00" (run it, show the output). If a run misses, first check
> whether the answer was semantically correct but failed on term choice — that is
> fixed in fixture vocabulary, never in the scorer; a prompt/lens change is a last
> resort and must be minimal. Do not weaken scorer checks; do not edit other
> fixtures; replay artifacts only under replay-output/. If the local model is
> unavailable, stop and report the blocker with the offline evidence instead of
> marking done. Stop after <N> turns.

**Final evidence:** the fixture directory, green unittest output, replay summary
with reproduction=1.00, and the miss analysis if any run was unstable.

---

## E. Replay campaign — run the corpus and act on evidence

**When:** the question framework changed (prompts, lenses, validator, scorer) and
the corpus must re-certify; or a scheduled evaluation run.

**Read first:** QUESTION-FRAMEWORK.md (Replay evaluation section), replay-output/
summaries from the previous campaign.

**Objective:**

> Run the known-bug replay corpus: `python3 bin/hunt_replay.py --runs <N> --output
> replay-output <fixture dirs>` — done means every fixture prints
> "reproduction=1.00" (show the output) and the per-run scores are recorded under
> replay-output/. Any miss gets a written analysis classified as architect miss,
> scorer artifact (term vocabulary), or runner failure, with the minimal fix applied
> at the correct layer and the offending fixture re-run to 1.00. Campaign quality is
> judged on recorded scores, not impressions; do not edit fixture source or scorer
> to force a pass; runner errors count as failed runs, never hidden. If the model
> runner is unavailable, stop and report the blocker with partial results preserved.
> Stop after <N> turns.

**Final evidence:** campaign summary lines, any miss analyses, and the re-run proof
for previously-missing fixtures.

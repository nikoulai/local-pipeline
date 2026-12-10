# Minimist pilot: critic omission diagnosis, 2026-12-10

## Inputs and limits

- Pinned source: `tests/replay-fixtures/minimist-constructor-pollution/workspace/index.js`,
  Minimist v1.2.5 at `aeb3e27dae0412de5c0494e9563a5f10c82cc7a9`, SHA-256
  `0feebc85297a35829a4a3a6c5346ddcca582052e5ebf0d33bd024abe8cd5245b`. Line numbers
  below refer to this file.
- Pilot record: `review-output/minimist-blinded-pilot-2026-12-10.md` (commit `bcfa731`).
- **The raw phase artifacts are unavailable.** `replay-output-minimist-pilot-20261210/` is
  ignored by Git. It is not on this workstation, not on the hunt server, and not on any
  pushed branch. The diagnosis therefore uses the pilot record's statement of the three
  final omissions (alias equality, positional unknown-option admission, and complete
  option-value extraction), checked against the pinned source. The critic's own wording
  and `source_basis` entries cannot be quoted. Each "claimed security failure" below is
  reconstructed from the omission name and the code that decides it.

## Written rules for a protocol-fatal invariant

These are the rules that applied to the failed pilot (`007b677`):

1. **Architect outcome rule** (`question_architect_prompt`): a meta question's YES answer
   must mean a core security contract fails: value created from nothing, assets moved
   without authority, control seized, invalid state accepted as valid, participants
   disagreeing about state, or an attacker causing a material availability or execution
   failure. "A local correctness bug is not a meta question unless its YES answer breaks a
   survival invariant."
2. **Generic-source rule** (`_question_source_rules`): protocol survival means "loss of the
   target's core security contract under the accepted threat model", derived from mapped
   source and specifications.
3. **Seeded contract** (fixture `project_context`): "Callers may supply arbitrary option
   names and values. Parsing must keep writes inside the returned result and must not
   change shared objects or executable functions elsewhere in the process."

The critic prompt restated none of these as an admission test for omissions. It said only
"omitted survival invariants or critical trust boundaries with no applicable meta
question". Its schema required `invariant`, `source_basis`, and `reason`. It did not
require an attacker path or an outcome. Any source-answerable property with a mapped basis
was therefore a valid omission, and each one forced another architect revision.

## Final critic omissions

| Omission | Attacker-controlled path in pinned source | Claimed security failure | Meets a written rule? |
|---|---|---|---|
| Alias equality | A token naming an option or an alias (`--name=v`, `--name v`, `-n v`) goes through the main loop (`103-191`) to `setArg` (`54-67`). That calls `setKey` for the typed key (`62`) and then for each alias (`64-66`). The alias table is built at `18-26`. String typing is copied to aliases at `28-33`, and line `31` indexes `flags.strings` with the alias array. Defaults are copied to aliases at `205-213`. | Different names for one option can carry different values or types in the returned `argv`. | **No.** Every write lands in the `argv` object returned to the same caller. No value, authority, control, or validity decision of the contract changes. There is one result read by one caller, so there are no disagreeing participants. Rule 3 accepts arbitrary option names and values. This is a local correctness property. |
| Positional unknown-option admission | `opts.unknown` is consulted only inside `setArg` (`55-57`) and for one positional at a time (`193`). Tokens after `--` are split off at `44-47` and appended at `215-225` without it. Under `opts.stopEarly`, tokens after the first positional are appended at `198-201` without it. | Input that the caller's unknown-option filter would reject still reaches the result. | **No.** The admitted tokens are strings appended to the caller's own `argv._` or `argv['--']` arrays. Rule 3 says callers may supply arbitrary values. Any harm depends on how the embedding application uses those arrays, and that code is outside mapped source. As a security question it is unanswerable from mapped source. |
| Complete option-value extraction | Short-option groups with `=` (`-k=a=b`) take `next.split('=')[1]` at `152-155`, which keeps only `a`. The long form (`--k=a=b`) uses the regex at `110` and keeps `a=b`. Numeric coercion runs at `59-61` through `isNumber` (`240-244`). | A supplied option value is not extracted completely or faithfully. | **No.** The attacker controls both the token and the value that results. Truncation or coercion changes only that attacker-supplied value inside the returned result. Parsing fidelity is not a written security outcome. |

### The invariant the architect already had

The last architect document already contained a source-grounded shared-state write
invariant. It meets all three rules:

- **Path:** a caller-supplied `--_.constructor.constructor.prototype.foo=bar` reaches
  `setArg` and then `setKey` (`69-95`).
- **Why the guard misses it:** traversal follows inherited `constructor` properties
  (`71-79`). The guards cover only `__proto__` and the Object, Number, String, and Array
  prototypes (`73-77`, `82-85`). So `o` reaches `Function.prototype`, and line `87`
  writes `foo` there.
- **Outcome:** this is a write outside the returned result into a process-shared
  executable object, which is exactly the boundary in rule 3.
- **Confirmation:** the hidden differential reproduces it, as recorded in the pilot's
  verification section.

## Conclusion

The critic did not reject the document for a missing protocol-fatal invariant. It
rejected it for three correctness properties that the mapped source can answer and that
none of the written rules protects. It did this across six revisions and about 1.0 million
tokens, and the decomposer and every worker lane never ran. The defect is general: the
critic had no admission test for an omission. It is not specific to argument parsers.

## Change

This is the smallest change that the evidence supports. It applies only to the critic and
does not touch the architect, decomposer, or revision limits:

1. **Prompt (`question_critic_prompt`).** An omitted invariant is reportable only when the
   critic can state:
   - an `attacker_path`: input under the accepted threat model, through the exact mapped
     entry to its sink; and
   - an `outcome`: exactly one written security outcome (`SECURITY_OUTCOMES`).

   The prompt also says that a property the documented security contract does not protect
   is a correctness property, not an omission, even when source can answer it. That
   includes a function's result matching its documented API when the effect stays with
   the same caller and the contract does not make that result a security decision. The
   critic must not report an omission that a retained meta question already serves.
   Omissions that meet the rule remain fatal.
2. **Validator (`validate_question_critique`).** Each omission must contain exactly
   `invariant`, `source_basis`, `attacker_path`, `outcome`, and `reason`. A missing field,
   a blank `attacker_path`, or an `outcome` outside the written classes is a validation
   error. That error uses the existing single critic validation correction. A qualifying
   omission still forces `verdict=fail` and an architect revision.

Direct tests: `tests/test_hunt_questions.py::CriticOmissionRuleTests` (8 tests).

The validator can check that an omission names a written outcome. It cannot check that
the label is true. A critic can still attach `invalid_state_acceptance` to a correctness
property. The held-out pilot measures whether the prompt rule reduces that in practice.
The Minimist critique was not used as a test case, so it does not become the evaluation
set.

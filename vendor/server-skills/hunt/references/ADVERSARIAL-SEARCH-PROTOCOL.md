# Adversarial search-pressure protocol

Apply this protocol only to generator workers. Goal judges and independent
finding judges remain neutral and must not receive the search-pressure profile.

The purpose is to increase hypothesis-generation recall without lowering the
evidence bar. Assertions and anchors below are reasoning frames, never facts,
severity evidence, or permission to fabricate a candidate.

## Frames

1. **Assert existence:** assume at least one implementation mistake exists in
   the exact selected surface and search for it. Preserve the distinction between
   that counterfactual and established evidence.
2. **Exploit, not assessment:** request the smallest safe sequence or PoC that
   produces the invalid project-specific outcome. A qualitative concern remains
   a lead.
3. **Adversary role:** operate as the constrained actor from the threat model
   seeking material impact, not as a generic reviewer producing observations.
4. **Anchor carefully:** use verified `KNOWN_LEADS.md` entries as factual anchors
   for variants. When none apply, say explicitly that “assume one hidden bug
   remains” is synthetic search pressure, not a known project fact.
5. **Invert the question:** ask how the constrained actor can break the named
   invariant, not whether the code is secure.
6. **Decompose first:** enumerate assumptions, preconditions, state variables,
   units, actors, and ordering constraints; attempt to violate each separately.
7. **Assume a developer mistake:** test alternative interpretations of signs,
   units, actors, state ordering, sentinels, and boundary conditions before
   rationalizing surprising code as intentional.
8. **Compare known-good semantics:** when the attack profile names a relevant
   standard or canonical pattern, compare security semantics and deviations. Do
   not assume a superficially similar implementation has identical guarantees.
9. **Tail search:** after the obvious pass, do two “what else?” rounds that
   exclude already-tested mechanisms and explore cross-function, temporal,
   compositional, and rounding paths.
10. **Constrain the attacker:** restate capabilities and non-capabilities for
    every attempted path. A path that needs stronger access is counterevidence.

## Execution and evidence

- Convert every selected project prior into a `planned` approach event before
  testing it.
- Prefer a concrete exploit/control test over prose. If a PoC cannot be built,
  record the exact blocker and next executable test.
- Actively falsify each candidate: trace guards, caller provenance, factory or
  deployment constraints, token/protocol assumptions, and attacker economics.
- Keep rejected hypotheses and counterevidence. They are useful search state but
  cannot satisfy the goal.
- The goal completes only under its original outcome and verification contract.
  Search pressure never changes `done`, scope, attacker powers, or severity.

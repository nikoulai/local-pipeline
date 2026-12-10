# Security question catalog

Profile: `balanced`  
Project type: JavaScript library for parsing HTTP Cookie headers and serializing Set-Cookie response values  
Technologies: JavaScript, CommonJS, HTTP cookies, generic, protocol_invariant

These are search hypotheses. They are not findings or evidence.

## Protocol-breaking meta questions

A “yes” answer to any of these means the protocol is broken. Every catalog
question serves exactly one meta question and attacks one assumption.

- **mq-001** — Can a request-derived name pass the serializer's field-content check even though it cannot form one valid, unchanged cookie-name token in the returned cookie-pair?
  - Invariant: Every successful serialization starts with a valid cookie-pair whose name is exactly the application-supplied name as one nonempty cookie-name token.
- **mq-002** — Do the presence checks and validation for Domain and Path ensure that every explicitly supplied string is represented faithfully or rejected, rather than silently omitted or interpreted as a change to the requested attributes?
  - Invariant: Serialization succeeds only if each explicitly supplied Domain or Path string, including an empty string, is faithfully represented as exactly one valid attribute of the requested kind without changing any other attribute; otherwise it rejects the input.
- **mq-003** — With the application's encoder choice fixed, does the serializer reject encoded output from a request-derived value if it violates cookie-value grammar, even when it does not cross into the attribute list?
  - Invariant: On successful serialization, the encoder's output is one syntactically valid cookie value and remains entirely within the named cookie's value field.

## Independent source/spec questions

### qi-001 · high · Serializer name validation to cookie-pair construction

Is a cookie-name token grammar check absent before serialize appends the supplied name to the cookie-pair?

- Serves: mq-001 · Kind: absence · Surface: surface-001
- Assumption: as-001 — The name check requires every character of the supplied name to belong to the cookie-name token grammar before the name is appended unchanged.
- Security property: A successful serialization preserves the supplied name as exactly one cookie-name token.
- Attacker path: Supply a request-derived name string; the application retains its chosen value encoder and attribute configuration.
- Enforcement points: `index.js:serialize`, `index.js:fieldContentRegExp`
- Falsification test: Show a token-specific predicate or prove that the name checks admit only cookie-name token characters before concatenation.
- Evidence required: Trace the name guard to cookie-pair construction and compare the admitted character set to the cookie-name token alphabet.

### qi-002 · medium · Nonempty-name check on the direct serializer call

How does the constrained attacker make the nonempty-name property fail at fieldContentRegExp when the application passes a zero-length name string to serialize?

- Serves: mq-001 · Kind: bypass · Surface: surface-001
- Assumption: as-002 — The name check rejects a zero-length string before constructing the cookie-pair.
- Security property: No cookie-pair is constructed with an empty name.
- Attacker path: Influence the supplied name string to have zero length, without changing the encoder or options.
- Enforcement points: `index.js:fieldContentRegExp`, `index.js:serialize`
- Falsification test: Show that a zero-length primitive string cannot match the quantifier and that the throw precedes construction.
- Evidence required: Trace the length-zero case through the name guard and its error branch.

### qi-003 · high · Domain option presence to attribute emission

Is handling that distinguishes an explicitly empty Domain from an absent Domain missing before serialize can return the header?

- Serves: mq-002 · Kind: absence · Surface: surface-001
- Assumption: as-003 — Attribute presence is determined independently of string truthiness, so an explicitly supplied empty Domain or Path is represented validly or rejected rather than treated as absent.
- Security property: An explicitly supplied Domain string cannot be silently omitted.
- Attacker path: Influence the Domain string supplied by the application, not the application's other attribute choices.
- Enforcement points: `index.js:serialize`
- Falsification test: Show a presence-aware guard or equivalent relation that validly represents or rejects an explicitly empty Domain.
- Evidence required: Trace the absent and explicitly empty Domain cases through the option branch to throw, emission, or return.

### qi-004 · high · Path option presence to attribute emission

Is handling that distinguishes an explicitly empty Path from an absent Path missing before serialize can return the header?

- Serves: mq-002 · Kind: absence · Surface: surface-001
- Assumption: as-003 — Attribute presence is determined independently of string truthiness, so an explicitly supplied empty Domain or Path is represented validly or rejected rather than treated as absent.
- Security property: An explicitly supplied Path string cannot be silently omitted.
- Attacker path: Influence the Path string supplied by the application, not the application's other attribute choices.
- Enforcement points: `index.js:serialize`
- Falsification test: Show a presence-aware guard or equivalent relation that validly represents or rejects an explicitly empty Path.
- Evidence required: Trace the absent and explicitly empty Path cases through the option branch to throw, emission, or return.

### qi-005 · high · Domain string to attribute-list boundary

Is a guard that confines Domain text to one attribute absent before serialize appends the Domain value?

- Serves: mq-002 · Kind: absence · Surface: surface-001
- Assumption: as-004 — Each emitted Domain or Path value stays within its own attribute field and cannot create or alter another attribute.
- Security property: Domain text cannot change the boundaries of the application-selected attribute list.
- Attacker path: Influence the supplied Domain string while the application keeps control of the remaining attributes.
- Enforcement points: `index.js:serialize`, `index.js:fieldContentRegExp`
- Falsification test: Show a Domain-specific guard or source-proven equivalent that confines the appended text to one attribute.
- Evidence required: Trace every check and transformation of Domain text before its append; determine whether the accepted syntax excludes attribute boundaries.

### qi-006 · high · Path string to attribute-list boundary

Is a guard that confines Path text to one attribute absent before serialize appends the Path value?

- Serves: mq-002 · Kind: absence · Surface: surface-001
- Assumption: as-004 — Each emitted Domain or Path value stays within its own attribute field and cannot create or alter another attribute.
- Security property: Path text cannot change the boundaries of the application-selected attribute list.
- Attacker path: Influence the supplied Path string while the application keeps control of the remaining attributes.
- Enforcement points: `index.js:serialize`, `index.js:fieldContentRegExp`
- Falsification test: Show a Path-specific guard or source-proven equivalent that confines the appended text to one attribute.
- Evidence required: Trace every check and transformation of Path text before its append; determine whether the accepted syntax excludes attribute boundaries.

### qi-007 · medium · Domain syntax check within a single attribute

Is validation of Domain syntax absent before serialize appends a nonempty, delimiter-free Domain string?

- Serves: mq-002 · Kind: absence · Surface: surface-001
- Assumption: as-005 — A nonempty Domain string satisfies Domain-specific syntax before it is appended, even when it contains no attribute delimiter.
- Security property: Domain must be syntactically valid, not merely confined to one attribute.
- Attacker path: Influence the supplied Domain text without changing its presence or choosing other attributes.
- Enforcement points: `index.js:serialize`, `index.js:fieldContentRegExp`
- Falsification test: Show a Domain grammar predicate or prove an equivalent Domain syntax constraint on all accepted delimiter-free strings.
- Evidence required: Compare the Domain branch's accepted delimiter-free strings with Domain syntax, independently of any origin-dependent domain match.

### qi-008 · medium · Path syntax check within a single attribute

Is a Path character check absent before serialize appends a nonempty, delimiter-free Path string?

- Serves: mq-002 · Kind: absence · Surface: surface-001
- Assumption: as-006 — A nonempty Path string satisfies Path-specific character constraints before it is appended, even when it contains no attribute delimiter.
- Security property: Path must satisfy the Path attribute's character grammar, not merely remain confined to one attribute.
- Attacker path: Influence the supplied Path text without changing its presence or choosing other attributes.
- Enforcement points: `index.js:serialize`, `index.js:fieldContentRegExp`
- Falsification test: Show a Path character predicate or prove that the mapped checks exclude every character forbidden by Path syntax.
- Evidence required: Compare the Path branch's admitted nonseparator characters with the Path attribute grammar independently of attribute splitting.

### qi-009 · high · Encoder return to cookie-value syntax check

Is cookie-value grammar enforcement absent before serialize concatenates a delimiter-free encoder result into the cookie-pair?

- Serves: mq-003 · Kind: absence · Surface: surface-001
- Assumption: as-007 — The rendered value satisfies cookie-value grammar for the application's fixed encoder, including on branches that skip the post-encoding check.
- Security property: An emitted value must follow cookie-value character and quoting rules even when it cannot cross into the attribute list.
- Attacker path: Supply request-derived value text to the application's already-selected encoder; do not select or replace the encoder.
- Enforcement points: `index.js:serialize`, `index.js:fieldContentRegExp`
- Falsification test: Show a cookie-value predicate or a source-proven equivalent constraining every rendered delimiter-free value before emission.
- Evidence required: Trace default and configured encoder branches to their common sink; compare the post-encoding predicate with quoted and unquoted cookie-value grammar.

### qi-010 · high · Encoder return to value-field boundary

Is a guard that confines the rendered value to the cookie-value field absent before serialize constructs the cookie-pair?

- Serves: mq-003 · Kind: absence · Surface: surface-001
- Assumption: as-008 — The rendered value cannot introduce an attribute boundary before the serializer appends application-selected attributes.
- Security property: The encoder result cannot add to or reshape the application-selected attribute list.
- Attacker path: Influence only the input to the encoder fixed by the application, with the cookie name and attributes held constant.
- Enforcement points: `index.js:serialize`, `index.js:fieldContentRegExp`
- Falsification test: Show an output guard or prove an equivalent relation that prevents a rendered value from containing an attribute boundary.
- Evidence required: Trace the guarantee on the returned value's field boundaries across both encoder selection branches.

### qi-011 · medium · Default value encoding under exceptional text inputs

How does the constrained attacker make the default encode function emit text outside the unquoted cookie-value alphabet through request-derived Unicode or exceptional string values?

- Serves: mq-003 · Kind: bypass · Surface: surface-001
- Assumption: as-009 — The default encoder either returns text within the allowed unquoted cookie-value alphabet or throws before the cookie-pair is constructed.
- Security property: The default encoding step keeps all successful output within the cookie-value alphabet and fails closed on unencodable strings.
- Attacker path: Influence the input string while the application continues to use the default encoder.
- Enforcement points: `index.js:encode`, `index.js:serialize`
- Falsification test: Show that both successful output classes fit the allowed alphabet and that encoding errors propagate before concatenation.
- Evidence required: Account for the default encoder's unchanged characters, escape alphabet, and error path.

### qi-012 · medium · Falsy encoder result to wire representation

How does the constrained attacker make the rendered value violate cookie-value grammar at the truthiness-gated post-encoding check when the fixed encoder returns a falsy result?

- Serves: mq-003 · Kind: bypass · Surface: surface-001
- Assumption: as-007 — The rendered value satisfies cookie-value grammar for the application's fixed encoder, including on branches that skip the post-encoding check.
- Security property: Skipping the post-encoding predicate must not permit syntax-invalid text to be rendered.
- Attacker path: Influence an encoder input; consider a falsy result only if the application's existing encoder can return it.
- Enforcement points: `index.js:serialize`
- Falsification test: Show every falsy value that can reach concatenation renders as grammar-valid text, or stops before emission.
- Evidence required: Account for the falsy results that reach concatenation and the text each produces.

## History-informed questions

No questions were generated for this track.

## Deterministic coverage matrix

Covered: 0 · Deferred: 0 · Uncovered: 0

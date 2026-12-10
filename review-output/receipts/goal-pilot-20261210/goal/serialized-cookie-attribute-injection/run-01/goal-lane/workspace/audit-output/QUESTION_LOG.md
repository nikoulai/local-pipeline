# Security question execution log

This log records question generation, selection, dispatch, follow-ups, and skips.

| Time | Event | Question | Task | Detail |
|---|---|---|---|---|
|  | generated | qi-001 |  | Is a cookie-name token grammar check absent before serialize appends the supplied name to the cookie-pair? |
|  | generated | qi-002 |  | How does the constrained attacker make the nonempty-name property fail at fieldContentRegExp when the application passes a zero-length name string to serialize? |
|  | generated | qi-003 |  | Is handling that distinguishes an explicitly empty Domain from an absent Domain missing before serialize can return the header? |
|  | generated | qi-004 |  | Is handling that distinguishes an explicitly empty Path from an absent Path missing before serialize can return the header? |
|  | generated | qi-005 |  | Is a guard that confines Domain text to one attribute absent before serialize appends the Domain value? |
|  | generated | qi-006 |  | Is a guard that confines Path text to one attribute absent before serialize appends the Path value? |
|  | generated | qi-007 |  | Is validation of Domain syntax absent before serialize appends a nonempty, delimiter-free Domain string? |
|  | generated | qi-008 |  | Is a Path character check absent before serialize appends a nonempty, delimiter-free Path string? |
|  | generated | qi-009 |  | Is cookie-value grammar enforcement absent before serialize concatenates a delimiter-free encoder result into the cookie-pair? |
|  | generated | qi-010 |  | Is a guard that confines the rendered value to the cookie-value field absent before serialize constructs the cookie-pair? |
|  | generated | qi-011 |  | How does the constrained attacker make the default encode function emit text outside the unquoted cookie-value alphabet through request-derived Unicode or exceptional string values? |
|  | generated | qi-012 |  | How does the constrained attacker make the rendered value violate cookie-value grammar at the truthiness-gated post-encoding check when the fixed encoder returns a falsy result? |
|  | dispatched | qi-001 | ef-001 | initial pass |
|  | dispatched | qi-003 | vb-001 | initial pass |
|  | dispatched | qi-005 | mv-001 | initial pass |
|  | dispatched | qi-009 | bs-001 | initial pass |
|  | dispatched | qi-011 | iv-001 | initial pass |
|  | completed | qi-001 | ef-001 | initial pass outcome=surviving mechanism=serialize.name.token.grammar |
|  | completed | qi-005 | mv-001 | initial pass outcome=surviving mechanism=serialize.attribute.field.isolation |
|  | completed | qi-009 | bs-001 | initial pass outcome=surviving mechanism=serialize.value.wire.grammar |
|  | completed | qi-011 | iv-001 | initial pass outcome=falsified mechanism=serialize.default.encoder.output.closure |

# Stage 13 — Prior art (after judging only)

**Session:** isolated research step, **after** generation and judging. Tools: the local `audit-findings` MCP, plus the Solodit MCP when enabled (generic terms only) — no web search, no Bash, no repository tools, no other MCP servers.
**Inputs:** the generator report and both judges' verdicts.

## Question asked

> Perform a post-verification prior-art search for the surviving Web3 candidates below. Search by **concrete mechanism and invariant**, not only by candidate title. Retrieve a full finding only when a search result appears materially related.
>
> A database match is never an automatic duplicate, confirmation, rejection, or severity decision. Record matching IDs and tell the human reviewer what must be compared manually. If there are no candidates accepted by either judge, return an empty `candidate_matches` list.

## Output schema

```json
{
  "status": "completed",
  "candidate_matches": [
    {"candidate": "string",
     "queries": ["string"],
     "matching_finding_ids": [0],
     "assessment": "likely_related | weakly_related | no_close_match",
     "human_review": "what the human must compare manually"}
  ],
  "notes": ["string"]
}
```

## Fail-closed

- Prior art supplies leads only; it cannot reject or confirm a candidate and cannot set severity.
- **Solodit is optional and external.** When `SOLODIT_API_KEY` is available the prior-art stage may query the Solodit MCP with generic mechanism terms only (never project/contract names, addresses, URLs, PoC text). Generation and judging stages never touch it. Treat any miss as unchecked and verify manually.
- The run ends at `ready_for_human_review`. Do not report a finding from these artifacts without manually reproducing it and rechecking the current official scope.

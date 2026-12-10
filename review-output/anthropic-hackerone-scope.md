# Anthropic HackerOne program: scope and controlling rules

Checked **2026-12-07** using only official, public HackerOne sources. The program was in `public_mode`, offered bounties in USD, and its policy reported `last_policy_change_at: 2026-12-04T21:17:17.582Z`.

Primary sources:

- [Anthropic Bug Bounty Program](https://hackerone.com/anthropic?type=team) — canonical program page; the page's public HackerOne data supplied the policy, scope records, declarative-policy flags, and bounty table.
- [HackerOne Vulnerability Disclosure Standards](https://www.hackerone.com/disclosure-guidelines) — version 1.3, updated 2026-07-27.
- [Anthropic Model Safety Disclosure Program](https://hackerone.com/anthropic-model-safety) — the destination linked by the bug-bounty policy for model-safety issues.

## Controlling scope

The program has open-scope metadata (`has_open_scope: true`) and states:

> “This Policy covers all internet-facing information systems, applications, or websites owned, operated, or controlled by us, including any web or mobile applications hosted on those websites, including the Anthropic domain and related subdomains (collectively, ‘Information Systems’).”

That authorization does **not** extend to third-party-controlled systems, even under an Anthropic domain:

> “This Policy also does not cover any information systems, websites, or applications that are owned, operated, or controlled by any third party, including any service provider or contractor to the Company, even where under an Anthropic domain.”

Source: [Anthropic program page](https://hackerone.com/anthropic?type=team), `team.scope_description`.

### Structured assets

All rows below are submission- and bounty-eligible with a maximum severity of Critical unless marked otherwise. “Core” and “Non-Core” are the program's own reward classifications.

| Classification | Asset | HackerOne asset type | Controlling qualification |
|---|---|---|---|
| Core | `api.anthropic.com` | Domain | Core |
| Core | `console.anthropic.com` | Domain | Core |
| Core | `claude.ai` | Domain | Core |
| Core | API & SDKs | AI model | API, Python and TypeScript SDKs, and Python and TypeScript Agent SDKs; the scope instructs researchers to use `api-staging.anthropic.com` for API testing |
| Core | Claude Code | Other | Includes `github.com/anthropics/claude-code` and `github.com/anthropics/claude-code-action`, subject to the class-specific inclusions/exclusions below |
| Core | Official Clients | Other | Claude iOS, Android, and Desktop |
| Non-Core | Leaked Employee API Keys | Other | Submit the leaked credential; do **not** test beyond authenticating and immediately deauthenticating without exercising functionality. Anthropic may treat critical impact as Core at its discretion |
| Non-Core | `docs.anthropic.com` | Domain | Non-Core |
| Non-Core | `anthropic.atlassian.com` | Domain | External access to the named queues is intended; report only if sensitive information is accessible |
| Non-Core | `support.anthropic.com` | Domain | Non-Core |
| Non-Core | Infrastructure & Internal Apps/Services | Other | Anthropic-specific infrastructure, internal services, or Anthropic configuration/exposure in SaaS/cloud; not authorization to test a vendor's infrastructure |
| Non-Core | Claude in Chrome | Other | Official Chrome Web Store extension |
| Non-Core | Claude Desktop Extensions and Claude.ai MCP servers | Other | Only Anthropic-developed connector software; third-party-developed connectors are excluded |
| Non-Core | `github.com/anthropics` | Source code | Archived repos and forks are excluded unless impact to Anthropic assets is demonstrated |
| **Not eligible** | `https://github.com/modelcontextprotocol` | Source code | `eligible_for_submission: false`, `eligible_for_bounty: false`, maximum severity None; report OSS MCP issues to the affected repository's maintainers |

The policy additionally says that vulnerabilities on `claude.com` and `www.claude.com` are in scope as Non-Core unless impact to an otherwise Core asset is shown. GitHub Action vulnerabilities in in-scope repositories are likewise Non-Core unless they impact an otherwise Core asset.

Source: [Anthropic program page](https://hackerone.com/anthropic?type=team), `team.structured_scopes_search` and `team.policy_setting.policy`.

## Eligible vulnerability classes

There is no exhaustive CWE or weakness whitelist. The program says it is focused on vulnerabilities in Anthropic's “infrastructure and code.” Explicitly named eligible examples include:

- Anthropic infrastructure flaws causing unauthorized access, data exposure, or service disruption, including server misconfiguration, exposed internal services, and subdomain takeover.
- Internal-app flaws such as authentication bypass, privilege escalation, and XSS.
- Unauthorized disclosure of Anthropic confidential information through Anthropic-specific SaaS/cloud implementation or configuration.
- Claude Code: bypassing permission prompts for unauthorized command execution; bypassing prompts for writes outside the working directory; making a prompt show different parameters or tools from what will execute; and invisible command or tool execution.

Claude Code exclusions are abuse of intended CLI functionality; aliases, symlinks, or other environment-specific settings used to bypass prompts; and local storage of Claude Code credentials, configuration, or logs. Modifying files in the CWD while auto-accept-edits mode is enabled is expressly not treated as a Claude Code vulnerability.

Source: [Anthropic program page](https://hackerone.com/anthropic?type=team), structured-asset instructions and policy.

## Program-wide exclusions

The policy excludes these classes from rewards, subject to Anthropic's discretion:

- General security/email best practices, or missing SSL/TLS best practices, without a working proof of concept.
- Physical compromise or intrusion; insider compromise; social engineering, including phishing.
- Rate limiting or brute force on unauthenticated endpoints.
- Reflected file downloads.
- Account takeover, including brute force against accounts not owned by the researcher.
- Denial of service.
- Clickjacking on pages without sensitive actions.
- Missing `HttpOnly` or `Secure` cookie flags.
- Dependency hijacking.
- Widely publicized zero-days with no patch or with a patch available for less than 30 days.

Separately, reports of public zero-days whose official patch is less than seven days old are handled case by case. Model-output issues—jailbreaks, harmful-content generation, and hallucinations—are out of scope here and must go to the linked [Model Safety Disclosure Program](https://hackerone.com/anthropic-model-safety).

Source: [Anthropic program page](https://hackerone.com/anthropic?type=team), policy sections “Out of Scope Findings” and “Model Safety and Red Teaming.”

## Rewards

Rewards are USD ranges based on CVSS. Anthropic calls them “general guidelines” and retains discretion over reward decisions.

| Asset class | Low | Medium | High | Critical |
|---|---:|---:|---:|---:|
| Core | $250–$750 | $1,000–$2,500 | $3,000–$5,000 | $7,500–$10,000 |
| Non-Core | $100–$250 | $250–$750 | $1,000–$2,500 | $3,000–$5,000 |

Other reward rules:

- Documentation-only security-risk updates may receive $100 at Anthropic's discretion.
- Multiple vulnerabilities caused by one underlying issue receive one bounty.
- For duplicates, only the first fully reproducible report is rewarded.
- Research Preview or Beta features are Non-Core for one month after initial release.
- Vulnerabilities fixed by third parties in coordination with Anthropic are rewarded at Anthropic's discretion.

Source: [Anthropic program page](https://hackerone.com/anthropic?type=team), `team.bounty_table` and policy “Program Rules.”

## Research, traffic, and data handling

No numeric request-rate cap is stated. The controlling traffic rule is to avoid disruption, including denial of service and “using tools that generate substantial amounts of traffic.” DoS is excluded, as are unauthenticated-endpoint rate-limit/brute-force findings.

Testing must be limited to what is minimally necessary to prove the issue. Researchers must avoid data destruction, use, access, or acquisition and must avoid accessing communications or other stored/transmitted data unless inadvertent. The policy says:

> “You will not exfiltrate, download, or otherwise retain any data that you collect. If you inadvertently access any data, you will report such access to us as part of your report.”

Researchers must not compromise any account other than their own. Reports should not include third-party PII. Any later disclosure cannot include third-party confidential or personal information.

Submitting a report represents that the reporter authored the work and grants Anthropic full rights to use the report data, including sharing details with third parties as needed to address vulnerabilities.

Sources: [Anthropic program page](https://hackerone.com/anthropic?type=team), “Research Guidelines” and “Program Rules”; [HackerOne Vulnerability Disclosure Standards](https://www.hackerone.com/disclosure-guidelines), “Program Participation & Submission Process” and “Disclosure Process.”

## Reporting and participant requirements

- Provide a detailed report with reproducible steps; insufficiently reproducible reports are not reward-eligible.
- Validate the vulnerability and include a working proof of concept. False-positive or theoretical scanner/AI reports may be closed as Not Applicable.
- Use the assigned `@wearehackerone.com` address when creating test accounts and add `X-HackerOne-Handle: <your handle>` to requests.
- Submit one vulnerability per report unless chaining is necessary to demonstrate impact.
- Direct policy/research questions to `bugbounty@anthropic.com`.

Reward-ineligible participants include anyone who currently works with Anthropic or did so within the preceding 12 months (including employees, contractors, consultants, vendors, and specified affiliates), their immediate family/household members, and persons reporting from comprehensively sanctioned jurisdictions or blocked by OFAC. Anthropic retains sole discretion over eligibility; it may still review and fix an ineligible participant's report without paying a reward.

Source: [Anthropic program page](https://hackerone.com/anthropic?type=team), “Program Rules,” “Eligibility,” and “Research Guidelines.”

## Disclosure and safe harbor

Anthropic requires coordinated disclosure and written confirmation before disclosure:

> “Please do not disclose the existence of or any details relating to a discovered vulnerability to a third party or to the public until you have received written confirmation from us.”

HackerOne's general standards say an individual program policy may supersede the general guidelines. Their 180-day last-resort disclosure path applies only “unless otherwise prohibited by the program's policy”; therefore Anthropic's written-confirmation condition controls. Researchers remain free to report similar vulnerabilities in other organizations' services.

The program metadata says `protected_by_gold_standard_safe_harbor: true`. Its operative safe-harbor text is:

> “If you, in our sole determination, make a good-faith effort to research and disclose vulnerabilities in accordance with this Policy and the above Research Guidelines, we will not pursue any legal action because of your research or responsible disclosure, subject to Anthropic's compliance with applicable laws and legal obligations. To qualify for safe harbor, disclosures to us must be unconditional and may not involve extortion or threats.”

Anthropic also promises to protect the researcher's name/contact details absent consent or lawful process, acknowledge submissions within three business days, make best efforts to provide updates, and attribute the researcher with permission.

Sources: [Anthropic program page](https://hackerone.com/anthropic?type=team), policy “Disclosure Policy,” “Your Expectations of Us,” and “Safe Harbor,” plus `team.declarative_policy`; [HackerOne Vulnerability Disclosure Standards](https://www.hackerone.com/disclosure-guidelines).

## Access and completeness note

- A direct unauthenticated `GET https://hackerone.com/anthropic?type=team` returned HTTP 200, but only the client-rendered HTML shell.
- Browser-backed inspection was attempted and could not start because the installed browser client referenced a missing local runtime module (`browser-service.mjs`). A direct Python HTTP client was also blocked by HackerOne's Cloudflare layer with HTTP 403.
- Using the ordinary unauthenticated page-session flow with `curl`—GET the canonical page, retain its session cookies and page-provided CSRF token, then invoke the public read-only operations used by HackerOne's own frontend—returned HTTP 200. No login, account, submission, scanning, or active security testing was used.
- Retrieved fields included `team.scope_description`, `team.policy_setting.policy`, `team.structured_scopes_search` (15 records, no next page), `team.bounty_table`, and `team.declarative_policy`.
- Not stated by the official sources: a numeric request-rate cap or an exhaustive general vulnerability-class/CWE whitelist.

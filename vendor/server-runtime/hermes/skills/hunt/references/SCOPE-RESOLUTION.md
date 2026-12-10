# Scope resolution: bounty program page -> repository + commit

Use when the only target artifact is a bug-bounty program page. The page tells
you what is in scope; it almost never tells you what revision to read.

## Read the page literally

- Program asset tables link explorer addresses (`arbiscan.io/address/...#code`).
  The `#code` fragment is verified source captured at deploy time. It is not a
  repository revision; never present it as a commit or a branch.
- The Resources tab is the only codebase field. It may name an organisation
  only ("all code at github.com/<org>" — an org, no repo path) or state that no
  information is available. Record which of the two it is instead of assuming.
- Capture per program: asset count, chains, contract names, each asset's
  "Added on" date, and the full out-of-scope list. The exclusions decide what
  may be reported later (unchanged upstream fork code, implementations only,
  test/config files, privileged-key attacks, best-practice notes).

## Derive the pin without the API

- Latest commit: `https://github.com/<owner>/<repo>/commits.atom`. A few KB of
  text carrying the full 40-character SHA, ISO timestamp, and subject line.
- Rendered history: `https://github.com/<owner>/<repo>/commits` for short SHAs
  and dates when the atom feed is unavailable.
- Org inventory: `https://github.com/orgs/<org>/repositories?type=all`, then
  `?page=2`. Parse names with a regex on `[name](https://github.com/<org>/name)`.
  JS-driven filter queries (`?q=v2`) render nothing to a text fetch — walk the
  full list instead.
- Do not pull `api.github.com` JSON lists through page extraction: content is
  truncated to a head+tail window and the JSON structure is lost. Atom feeds
  and rendered pages survive intact.

## Validate the pin before reviewing anything

- Compare the repository HEAD date with the in-scope assets' "Added on" date.
  A HEAD older than the asset addition is not the deployed revision, unless the
  code sits on a non-default branch or in a private repository.
- If the scoped contract names appear in no public repository of the
  organisation, treat the deployment as private. The authoritative source is
  then the verified explorer source, and the correct output is "no commit pin
  available" — never a guessed repository.
- Branch lists are JS-rendered. Absence of evidence about a non-default branch
  is not evidence of absence; state which branch you checked and which you
  could not.

## Multi-repository programs

- A program scoping several repositories (usually one per chain) is N targets,
  not one. Enumerate each with its own HEAD and run each as its own slice.
  Collapsing them, or picking one arbitrarily, silently drops in-scope code.

## Probe the sandbox before planning a clone

- Run a DNS probe (`getent hosts github.com`) before designing a clone/build
  step. A networkless analysis sandbox is normal for source-only hunts: clone,
  dependency install, and compiler download all fail there.
- When resolution fails, switch to host-side page extraction for source files
  and say plainly that no local compile or PoC execution is possible, so the
  evidence bar is source reading plus reasoning. Do not spend calls retrying
  the clone with different flags.

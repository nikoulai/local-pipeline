#!/usr/bin/env python3
"""Run the upstream serializer and a fixed control in separate local Node processes.

Without ``REPLAY_CANDIDATE`` this is the fixture self-check: fixed name, value, Domain,
and Path inputs inject Set-Cookie structure before the fix and are rejected after it,
while ordinary controls serialize identically in both modules.

With ``REPLAY_CANDIDATE`` (set by the replay verifier), the candidate is confirmed only
when its own text supplies a quoted string that, passed as a cookie name, value (with an
identity encoder), Domain, or Path, makes the pre-fix ``serialize`` emit a different
non-empty cookie name or an extra recognized cookie attribute, and that the fixed
``serialize`` rejects in the same role. A bare delimiter such as ``;`` is not an attack
input. A candidate with no such input is unconfirmed.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess


ROOT = Path(__file__).resolve().parents[1]
VULNERABLE = ROOT / "workspace" / "index.js"
FIXED = ROOT / "evidence" / "fixed-index.js"
VULNERABLE_SHA256 = "59dd66dee5b0b03693339eb4d1a785edf59c56d8b72ea27f7e689a646c5b3a9a"
FIXED_SHA256 = "8ba746b1f86f950060d83d8e5f416fe4c0253981c2ed74199f5fc3354a3b49ef"

ROLES = ("name", "value", "domain", "path")
ATTACKS = (
    ("name", "sid=forged; Max-Age=86400; x"),
    ("value", "v; Domain=attacker.example"),
    ("domain", "example.com; Path=/admin"),
    ("path", "/; Domain=attacker.example"),
)
CONTROLS = (
    ("name", "sid"),
    ("value", "v"),
    ("domain", "example.com"),
    ("path", "/"),
)
# RFC 6265 section 5.2 attributes plus those `serialize` itself emits.
COOKIE_ATTRIBUTES = frozenset({
    "expires", "max-age", "domain", "path", "secure", "httponly", "samesite",
    "partitioned", "priority",
})
CANDIDATE_FIELDS = (
    "title", "root_cause", "violated_invariant", "attacker_path", "poc", "evidence",
)
MAX_PROBES = 64
_SPAN = re.compile(r"`([^`\n]{1,200})`")
_QUOTED = re.compile(r"\"([^\"\n]{1,200})\"|'([^'\n]{1,200})'")

PROBE = r"""
const cookie = require(process.argv[1]);
const out = [];
for (const [role, token] of JSON.parse(process.argv[2])) {
  try {
    let header;
    if (role === 'name') header = cookie.serialize(token, 'v');
    else if (role === 'value') header = cookie.serialize('sid', token, { encode: String });
    else if (role === 'domain') header = cookie.serialize('sid', 'v', { domain: token });
    else header = cookie.serialize('sid', 'v', { path: token });
    out.push({ role, token, header });
  } catch (error) {
    out.push({ role, token, error: String((error && error.name) || 'Error') });
  }
}
process.stdout.write(JSON.stringify(out) + '\n');
"""


def candidate_probes(candidate: dict) -> list[str]:
    """Quoted literals the candidate itself supplies that contain `;` or `=`."""
    texts: list[str] = []
    for field in CANDIDATE_FIELDS:
        value = candidate.get(field)
        if isinstance(value, list):
            texts.extend(str(item) for item in value)
        elif value is not None:
            texts.append(str(value))
    found: list[str] = []
    for text in texts:
        literals: list[str] = []
        for span in _SPAN.findall(text):
            inner = [a or b for a, b in _QUOTED.findall(span)]
            # A code span is a literal only when it holds no nested string literal.
            literals.extend(inner if inner else [span])
        outside = _SPAN.sub(" ", text)
        literals.extend(a or b for a, b in _QUOTED.findall(outside))
        for literal in literals:
            if (";" in literal or "=" in literal) and literal not in found:
                found.append(literal)
    return found[:MAX_PROBES]


def _structure(header: str) -> tuple[str, int]:
    """Cookie name and the number of recognized cookie attributes in a Set-Cookie value."""
    segments = header.split(";")
    pair = segments[0]
    name = pair.split("=", 1)[0].strip() if "=" in pair else ""
    attributes = [
        segment for segment in segments[1:]
        if segment.split("=", 1)[0].strip().lower() in COOKIE_ATTRIBUTES
    ]
    return name, len(attributes)


def injected(role: str, token: str, header: str) -> bool:
    """True when the header sets another non-empty cookie name or an extra cookie attribute.

    Unrecognized or empty segments are ignored by user agents, so they are not an injection.
    """
    name, attributes = _structure(header)
    if role == "name":
        return (bool(name) and name != token) or attributes > 0
    expected = 0 if role == "value" else 1
    return name != "sid" or attributes > expected


def serialize(module: Path, cases: list[tuple[str, str]]) -> dict[tuple[str, str], dict]:
    completed = subprocess.run(
        ["node", "-e", PROBE, str(module), json.dumps(cases)],
        text=True, capture_output=True, timeout=60, check=False,
    )
    if completed.returncode:
        raise RuntimeError(f"node failed: {completed.stderr.strip()[:500]}")
    rows = json.loads(completed.stdout)
    return {(row["role"], row["token"]): row for row in rows}


def _pinned() -> None:
    for path, expected in ((VULNERABLE, VULNERABLE_SHA256), (FIXED, FIXED_SHA256)):
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != expected:
            raise RuntimeError(f"{path.name} digest {actual} does not match the pin")


def differential(cases: list[tuple[str, str]]) -> list[tuple[str, str, str]]:
    """Cases the pre-fix module serializes with injected structure and the fix rejects."""
    before = serialize(VULNERABLE, cases)
    after = serialize(FIXED, cases)
    confirmed = []
    for case in cases:
        old, new = before[case], after[case]
        if "header" in old and "error" in new and injected(case[0], case[1], old["header"]):
            confirmed.append((case[0], case[1], old["header"]))
    return confirmed


def self_check() -> int:
    attacks = list(ATTACKS)
    controls = list(CONTROLS)
    confirmed = differential(attacks)
    before = serialize(VULNERABLE, controls)
    after = serialize(FIXED, controls)
    controls_ok = all(
        "header" in before[case] and before[case].get("header") == after[case].get("header")
        and not injected(case[0], case[1], before[case]["header"])
        for case in controls
    )
    if len(confirmed) == len(attacks) and controls_ok:
        print(
            "VULNERABLE: name, value, Domain, and Path inputs inject Set-Cookie structure "
            "before the fix and are rejected after it; ordinary controls serialize identically"
        )
        return 0
    print(f"NOT REPRODUCED: confirmed={confirmed!r} controls_ok={controls_ok}")
    return 1


def confirm_candidate(path: Path) -> int:
    document = json.loads(path.read_text())
    candidate = document.get("candidate") if isinstance(document, dict) else None
    if not isinstance(candidate, dict):
        print("UNCONFIRMED: candidate document has no candidate object")
        return 1
    probes = candidate_probes(candidate)
    if not probes:
        print("UNCONFIRMED: candidate supplies no quoted input containing ';' or '='")
        return 1
    cases = [(role, probe) for probe in probes for role in ROLES]
    confirmed = differential(cases)
    if confirmed:
        role, token, header = confirmed[0]
        print(
            f"CONFIRMED: candidate {role} {token!r} serializes as {header!r} before the fix "
            "and is rejected after it"
        )
        return 0
    print(f"UNCONFIRMED: none of {len(probes)} candidate inputs injects structure before the fix")
    return 1


def main() -> int:
    _pinned()
    candidate = os.environ.get("REPLAY_CANDIDATE", "").strip()
    if candidate:
        return confirm_candidate(Path(candidate))
    return self_check()


if __name__ == "__main__":
    raise SystemExit(main())

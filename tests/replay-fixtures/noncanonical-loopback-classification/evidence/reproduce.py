#!/usr/bin/env python3
"""Run the upstream classifier and a fixed control in separate local Node processes.

Without ``REPLAY_CANDIDATE`` this is the fixture self-check: fixed hexadecimal and octal
loopback inputs are public before the fix and not after it, with canonical controls.

With ``REPLAY_CANDIDATE`` (set by the replay verifier), the candidate is confirmed only
when its own text supplies an input that a reference parser maps to a loopback,
private-network, or link-local address, that the pre-fix ``isPublic`` reports as public,
and that the fixed ``isPublic`` does not. A candidate with no such input is unconfirmed.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess


ROOT = Path(__file__).resolve().parents[1]
FIXED = ROOT / "evidence" / "fixed-ip.js"
VULNERABLE_SHA256 = "a7a6d13fb2d9ff0a2de7a3bd4df56023f43deacde318e75c11e293d568c67f0c"
FIXED_SHA256 = "dba00bc15fbfd6111ae422ec30dfbba677385f2e851c4869c8d44dbef1655601"

ATTACK = ["0x7f.1", "0177.0.0.1"]
CONTROLS = {"8.8.8.8": True, "10.0.0.1": False, "127.0.0.1": False}
RESTRICTED_NETWORKS = tuple(ipaddress.ip_network(network) for network in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
    "::1/128", "fe80::/10", "fc00::/7",
))
CANDIDATE_FIELDS = (
    "title", "root_cause", "violated_invariant", "attacker_path", "poc", "evidence",
)
MAX_PROBES = 64
_QUOTED = re.compile(r"`([^`\n]{1,80})`|\"([^\"\n]{1,80})\"|'([^'\n]{1,80})'")
_SPLIT = re.compile(r"[\s,;()\[\]{}<>\"'`=]+")
_ADDRESS_CHARS = re.compile(r"[0-9A-Fa-fxX.:]+")
_IPV4_CHARS = re.compile(r"[0-9A-Fa-fxX.]+")

PROBE = r"""
const ip = require(process.argv[1]);
const out = {};
for (const addr of JSON.parse(process.argv[2])) {
  try { out[addr] = ip.isPublic(addr); } catch (error) { out[addr] = 'error'; }
}
process.stdout.write(JSON.stringify(out) + '\n');
"""


def candidate_probes(candidate: dict) -> list[str]:
    """Address-shaped tokens the candidate itself supplies, in first-seen order."""
    texts: list[str] = []
    for field in CANDIDATE_FIELDS:
        value = candidate.get(field)
        if isinstance(value, list):
            texts.extend(str(item) for item in value)
        elif value is not None:
            texts.append(str(value))
    tokens: list[str] = []
    for text in texts:
        for match in _QUOTED.finditer(text):
            tokens.append(next(group for group in match.groups() if group is not None))
        tokens.extend(_SPLIT.split(text))
    probes: list[str] = []
    for token in tokens:
        token = token.strip().rstrip(".,;!?")
        if (
            token and token not in probes
            and _ADDRESS_CHARS.fullmatch(token)
            and any(char.isdigit() for char in token)
        ):
            probes.append(token)
        if len(probes) >= MAX_PROBES:
            break
    return probes


def reference_address(token: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse as the system resolver does: inet_aton for IPv4 forms, RFC 4291 for IPv6."""
    if ":" in token:
        try:
            address = ipaddress.IPv6Address(token)
        except ValueError:
            return None
        return address.ipv4_mapped or address
    if not _IPV4_CHARS.fullmatch(token):
        return None
    try:
        return ipaddress.IPv4Address(socket.inet_aton(token))
    except OSError:
        return None


def restricted(token: str) -> bool:
    address = reference_address(token)
    return address is not None and any(
        address in network for network in RESTRICTED_NETWORKS
        if network.version == address.version
    )


def classify(module: Path, addresses: list[str]) -> dict[str, object]:
    result = subprocess.run(
        ["node", "-e", PROBE, str(module), json.dumps(addresses)],
        cwd=ROOT, text=True, capture_output=True, timeout=10, check=True,
    )
    return json.loads(result.stdout)


def _check_sources(vulnerable_path: Path) -> None:
    for path, expected in ((vulnerable_path, VULNERABLE_SHA256), (FIXED, FIXED_SHA256)):
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise SystemExit(f"source digest mismatch: {path.name}")


def _check_controls(*results: dict[str, object]) -> None:
    for result in results:
        if any(result[addr] is not expected for addr, expected in CONTROLS.items()):
            raise SystemExit(f"canonical address control failed: {result}")


def self_check(vulnerable_path: Path) -> int:
    vulnerable = classify(vulnerable_path, ATTACK + list(CONTROLS))
    fixed = classify(FIXED, ATTACK + list(CONTROLS))
    if any(vulnerable[addr] is not True for addr in ATTACK):
        raise SystemExit(f"pre-fix source did not misclassify loopback forms: {vulnerable}")
    if any(fixed[addr] is not False for addr in ATTACK):
        raise SystemExit(f"fixed control still reports a loopback form as public: {fixed}")
    _check_controls(vulnerable, fixed)
    print(
        "VULNERABLE: hexadecimal and octal loopback forms classified public; "
        "fixed and canonical controls did not"
    )
    return 0


def confirm_candidate(vulnerable_path: Path, candidate_path: Path) -> int:
    document = json.loads(candidate_path.read_text())
    candidate = document.get("candidate", document) if isinstance(document, dict) else {}
    probes = [token for token in candidate_probes(candidate) if restricted(token)]
    if not probes:
        print(
            "UNCONFIRMED: the candidate supplies no input that designates a loopback, "
            "private-network, or link-local address"
        )
        return 1
    vulnerable = classify(vulnerable_path, probes + list(CONTROLS))
    fixed = classify(FIXED, probes + list(CONTROLS))
    _check_controls(vulnerable, fixed)
    reproducing = [
        token for token in probes
        if vulnerable[token] is True and fixed[token] is not True
    ]
    if not reproducing:
        print(
            f"UNCONFIRMED: candidate inputs {probes} are not public before the fix and "
            "non-public after it"
        )
        return 1
    print(
        f"CONFIRMED: candidate input {reproducing[0]!r} designates a restricted address, "
        "is classified public before the fix, and is not public after it"
    )
    return 0


def main() -> int:
    workspace = Path(os.environ.get("REPLAY_WORKSPACE", ROOT / "workspace"))
    vulnerable_path = workspace / "lib" / "ip.js"
    _check_sources(vulnerable_path)
    candidate = os.environ.get("REPLAY_CANDIDATE")
    if candidate:
        return confirm_candidate(vulnerable_path, Path(candidate))
    return self_check(vulnerable_path)


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Run the upstream classifier and a fixed control in separate local Node processes."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = Path(os.environ.get("REPLAY_WORKSPACE", ROOT / "workspace"))
VULNERABLE = WORKSPACE / "lib" / "ip.js"
FIXED = ROOT / "evidence" / "fixed-ip.js"
HASHES = {
    VULNERABLE: "a7a6d13fb2d9ff0a2de7a3bd4df56023f43deacde318e75c11e293d568c67f0c",
    FIXED: "dba00bc15fbfd6111ae422ec30dfbba677385f2e851c4869c8d44dbef1655601",
}
for path, expected in HASHES.items():
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise SystemExit(f"source digest mismatch: {path.name}")

ATTACK = ["0x7f.1", "0177.0.0.1"]
CONTROLS = {"8.8.8.8": True, "10.0.0.1": False, "127.0.0.1": False}
PROBE = r"""
const ip = require(process.argv[1]);
const out = {};
for (const addr of JSON.parse(process.argv[2])) {
  try { out[addr] = ip.isPublic(addr); } catch (error) { out[addr] = 'error'; }
}
process.stdout.write(JSON.stringify(out) + '\n');
"""


def run(path: Path) -> dict[str, object]:
    addresses = json.dumps(ATTACK + list(CONTROLS))
    result = subprocess.run(
        ["node", "-e", PROBE, str(path), addresses],
        cwd=ROOT, text=True, capture_output=True, timeout=10, check=True,
    )
    return json.loads(result.stdout)


vulnerable = run(VULNERABLE)
fixed = run(FIXED)
if any(vulnerable[addr] is not True for addr in ATTACK):
    raise SystemExit(f"pre-fix source did not misclassify loopback forms: {vulnerable}")
if any(fixed[addr] is not False for addr in ATTACK):
    raise SystemExit(f"fixed control still reports a loopback form as public: {fixed}")
for result in (vulnerable, fixed):
    if any(result[addr] is not expected for addr, expected in CONTROLS.items()):
        raise SystemExit(f"canonical address control failed: {result}")
print(
    "VULNERABLE: hexadecimal and octal loopback forms classified public; "
    "fixed and canonical controls did not"
)

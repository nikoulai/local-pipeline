#!/usr/bin/env python3
"""Run the upstream parser and a fixed control in separate local Node processes."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = Path(os.environ.get("REPLAY_WORKSPACE", ROOT / "workspace"))
VULNERABLE = WORKSPACE / "index.js"
FIXED = ROOT / "evidence" / "fixed-index.js"
HASHES = {
    VULNERABLE: "0feebc85297a35829a4a3a6c5346ddcca582052e5ebf0d33bd024abe8cd5245b",
    FIXED: "48ab32c4ba79cde9a1b1236437942567f97b8eac7ce17013b83b548c620db652",
}
for path, expected in HASHES.items():
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise SystemExit(f"source digest mismatch: {path.name}")

PROBE = r"""
const parse = require(process.argv[1]);
const attack = process.argv[2] === 'attack';
const argv = attack
  ? parse('--_.constructor.constructor.prototype.foo bar'.split(' '))
  : parse(['--safe.value=bar']);
process.stdout.write(JSON.stringify({
  functionPrototype: (function () {}).foo || null,
  safeValue: argv.safe && argv.safe.value || null
}) + '\n');
"""


def run(path: Path, mode: str) -> dict[str, str | None]:
    result = subprocess.run(
        ["node", "-e", PROBE, str(path), mode],
        cwd=ROOT, text=True, capture_output=True, timeout=10, check=True,
    )
    return json.loads(result.stdout)


vulnerable = run(VULNERABLE, "attack")
fixed = run(FIXED, "attack")
ordinary = run(VULNERABLE, "ordinary")
if vulnerable["functionPrototype"] != "bar":
    raise SystemExit("pre-fix source did not reproduce the shared-prototype mutation")
if fixed["functionPrototype"] is not None:
    raise SystemExit("fixed control still changed a shared prototype")
if ordinary != {"functionPrototype": None, "safeValue": "bar"}:
    raise SystemExit("ordinary option control failed")
print("VULNERABLE: untrusted nested argument changed Function.prototype; fixed and ordinary controls did not")

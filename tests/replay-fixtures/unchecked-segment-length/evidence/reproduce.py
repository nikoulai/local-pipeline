#!/usr/bin/env python3
"""Compile and execute the duplicate-input flag differential."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile


fixture_root = Path(__file__).resolve().parents[1]
workspace = Path(os.environ.get("REPLAY_WORKSPACE", fixture_root / "workspace"))
block_source = (workspace / "src/validation.cpp").read_text()
tx_source = (workspace / "src/consensus/tx_verify.cpp").read_text()
if "CheckTransaction(*tx, state, false)" not in block_source:
    raise SystemExit("pinned CheckBlock call no longer disables duplicate checks")
if "bad-txns-inputs-duplicate" not in tx_source or "fCheckDuplicateInputs" not in tx_source:
    raise SystemExit("transaction duplicate-input enforcement is missing from mapped source")

with tempfile.TemporaryDirectory(prefix="bitcoin-replay-") as temp:
    binary = Path(temp) / "poc"
    compile_result = subprocess.run(
        ["clang++", "-std=c++17", str(Path(__file__).with_name("poc.cpp")), "-o", str(binary)],
        text=True, capture_output=True, check=False,
    )
    if compile_result.returncode:
        print(compile_result.stderr.strip())
        raise SystemExit(compile_result.returncode)
    result = subprocess.run([str(binary)], text=True, capture_output=True, check=False)
print(result.stdout.strip())
if result.returncode:
    print(result.stderr.strip())
    raise SystemExit(result.returncode)

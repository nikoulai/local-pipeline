#!/usr/bin/env python3
"""Compile and execute the raw-to-canonical sighash collision model."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile


fixture_root = Path(__file__).resolve().parents[1]
workspace = Path(os.environ.get("REPLAY_WORKSPACE", fixture_root / "workspace"))
source = (workspace / "zebra-script/src/lib.rs").read_text()
if "hash_type.signed_outputs()" not in source or "hash_type.raw_bits()" in source:
    raise SystemExit("source is not the pinned canonicalizing implementation")

with tempfile.TemporaryDirectory(prefix="zebra-replay-") as temp:
    binary = Path(temp) / "poc"
    compile_result = subprocess.run(
        ["rustc", str(Path(__file__).with_name("poc.rs")), "-o", str(binary)],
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

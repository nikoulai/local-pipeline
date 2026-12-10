#!/usr/bin/env python3
"""Compile a minimal model of the missing base anchor and execute it."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile


fixture_root = Path(__file__).resolve().parents[1]
workspace = Path(os.environ.get("REPLAY_WORKSPACE", fixture_root / "workspace"))
source = (workspace / "halo2_gadgets/src/ecc/chip/mul/incomplete.rs").read_text()
if "region.assign_advice(|| \"x_p\"" not in source or "anchor x_p to base" in source:
    raise SystemExit("source is not the pinned unanchored implementation")

with tempfile.TemporaryDirectory(prefix="halo2-replay-") as temp:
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

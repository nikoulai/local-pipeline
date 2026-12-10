#!/usr/bin/env python3
"""Differentially execute the initializer semantics from the pinned source."""

from __future__ import annotations

import os
from pathlib import Path
import re


fixture_root = Path(__file__).resolve().parents[1]
workspace = Path(os.environ.get("REPLAY_WORKSPACE", fixture_root / "workspace"))
source = (workspace / "src/cookies.ts").read_text()
match = re.search(r"let decoded = (true|false)\s+for \(let i = 0; i < secrets.length", source)
if not match:
    raise SystemExit("could not locate the rotation accumulator in pinned source")


def accepts(initial: bool, verification_results: list[bool]) -> bool:
    decoded = initial
    for verified in verification_results:
        if verified:
            decoded = True
            break
    return decoded


vulnerable_initial = match.group(1) == "true"
if not accepts(vulnerable_initial, [False, False]):
    raise SystemExit("pinned source no longer reproduces the vulnerable outcome")
if accepts(False, [False, False]):
    raise SystemExit("fixed differential control unexpectedly accepted")
print("VULNERABLE: no secret matched, but decoded remained true")

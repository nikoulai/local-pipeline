"""Chia blockchain node adapter for the Web3 Hunter orchestration core.

Source-only adapter for the Chia blockchain node repository
(https://github.com/Chia-Network/chia-blockchain): Python node/wallet/daemon code
plus the chia_rs Rust boundary. No EVM tooling. The offline verifier runs the
repository's own Python test/simulator tooling (`tools/py`) inside the pinned
checkout against the generator's `audit-tests/` PoCs.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .base import AuditAdapter


CHIA_NODE = AuditAdapter(
    adapter_id="chia-node",
    display_name="Chia blockchain node (Python + Rust/CLVM)",
    chain="chia",
    languages=("python", "rust"),
    source_suffixes=(".py", ".rs", ".clsp", ".clvm"),
    default_include=(
        "chia/consensus",
        "chia/full_node",
        "chia/wallet",
        "chia/server",
        "chia/protocols",
        "chia/util",
        "chia/daemon",
        "chia/data_layer",
        "chia/rpc",
        "chia/types",
        "chia/simulator",
        "chia/harvester",
        "chia/farmer",
        "chia/timelord",
        "chia/solver",
    ),
    default_exclude=(
        "chia/_tests",
        "build_scripts",
        "tests",
        "docs",
        ".github",
        "install-gui.sh",
    ),
    expected_framework="python-pytest",
    verifier_id="chia-simulator-offline-v1",
    poc_directory="audit-tests",
    build_commands=(),
    poc_commands=(
        "tools/py -m pytest audit-tests -x -q",
        "tools/py -m pytest chia/_tests/core -x -q -k 'not full_sync'",
    ),
    balanced_skills=("hunt-source", "security-audit", "raptor-loop-hunt"),
    deep_skills=("hunt-source", "security-audit", "raptor-loop-hunt", "x-ray", "define-goal", "goal-prompt"),
    attack_worker_skills=("hunt-source", "raptor-loop-hunt", "security-audit"),
    discovery_skills=("hunt-source", "x-ray", "security-audit"),
    terminology=(
        "Chia terminology: coins (UTXOs) with parent_coin_info/puzzle_hash/amount; "
        "CLVM puzzles and solutions; spend bundles and aggregated BLS signatures; "
        "condition opcodes (AGG_SIG_*, CREATE_COIN, announcements, time locks); "
        "weight proofs and sub-epoch summaries; mempool fast-forward (FF) and dedup "
        "(DEDUP) spend types; signage points, sub-slots, VDFs and proofs of space; "
        "chia_rs is the Rust consensus crate; the Python node validates blocks, the "
        "wallet signs spends, the farmer/harvester/timelord/solver run the farm."
    ),
)

__all__ = ["CHIA_NODE"]

"""Solidity/EVM adapter backed by the offline Foundry verifier."""

from __future__ import annotations

from pathlib import Path

from .base import AuditAdapter


class EvmFoundryAdapter(AuditAdapter):
    def project_root(self, repo_dir: Path) -> Path:
        if (repo_dir / "foundry.toml").is_file():
            return repo_dir
        ignored = {".git", "lib", "node_modules", "dependencies", "vendor"}
        best: Path | None = None
        best_key: tuple[int, int, str] | None = None
        for toml in repo_dir.rglob("foundry.toml"):
            relative = toml.relative_to(repo_dir)
            if any(part in ignored for part in relative.parts):
                continue
            project = toml.parent
            key = (
                len(relative.parts),
                -sum(1 for _ in project.rglob("*.sol")),
                relative.as_posix(),
            )
            if best_key is None or key < best_key:
                best_key, best = key, project
        return best or repo_dir


EVM_FOUNDRY = EvmFoundryAdapter(
    adapter_id="evm-foundry",
    display_name="Solidity/EVM with Foundry",
    chain="evm",
    languages=("Solidity",),
    source_suffixes=(".sol",),
    default_include=("**/*.sol",),
    default_exclude=("lib/**", "node_modules/**", "vendor/**"),
    expected_framework="foundry",
    verifier_id="foundry-offline-v1",
    poc_directory="audit-tests",
    build_commands=("FOUNDRY_OFFLINE=true forge build",),
    poc_commands=("FOUNDRY_TEST=audit-tests FOUNDRY_OFFLINE=true forge test",),
    balanced_skills=(
        "hunt", "evm-accounting-hunt", "x-ray", "define-goal",
        "goal-prompt", "solidity-auditor",
    ),
    deep_skills=(
        "hunt", "evm-accounting-hunt", "x-ray", "define-goal",
        "goal-prompt", "solidity-auditor", "raptor-loop-hunt", "fizz",
    ),
    attack_worker_skills=("hunt", "solidity-auditor", "evm-accounting-hunt"),
    discovery_skills=("hunt", "x-ray", "define-goal", "goal-prompt", "solidity-auditor"),
    terminology=(
        "contracts, public/external functions, callers, calldata, token/value flows, "
        "storage transitions, callbacks, authorization, accounting and EVM execution"
    ),
)

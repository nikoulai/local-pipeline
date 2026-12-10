"""Stable adapter contract for the Web3 Hunter orchestration core."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any


class UnsupportedAdapterError(ValueError):
    """Raised when no installed adapter can safely handle a target."""


@dataclass(frozen=True)
class AuditAdapter:
    """Immutable product/language-specific policy consumed by huntctl.

    The core owns authorization, run state, isolation, artifacts, steering,
    judging and notifications. An adapter owns language/toolchain facts and the
    commands or skills required to generate and verify evidence for that target.
    """

    adapter_id: str
    display_name: str
    chain: str
    languages: tuple[str, ...]
    source_suffixes: tuple[str, ...]
    default_include: tuple[str, ...]
    default_exclude: tuple[str, ...]
    expected_framework: str
    verifier_id: str
    poc_directory: str
    build_commands: tuple[str, ...]
    poc_commands: tuple[str, ...]
    balanced_skills: tuple[str, ...]
    deep_skills: tuple[str, ...]
    attack_worker_skills: tuple[str, ...]
    discovery_skills: tuple[str, ...]
    terminology: str

    def validate_manifest(self, manifest: dict[str, Any]) -> None:
        if manifest.get("chain") != self.chain:
            raise UnsupportedAdapterError(
                f"adapter {self.adapter_id} supports chain={self.chain}, not "
                f"chain={manifest.get('chain')!r}"
            )
        build = manifest.get("build")
        framework = build.get("expected_framework") if isinstance(build, dict) else None
        if framework not in (None, self.expected_framework):
            raise UnsupportedAdapterError(
                f"adapter {self.adapter_id} requires build.expected_framework="
                f"{self.expected_framework!r}, not {framework!r}"
            )

    def project_root(self, repo_dir: Path) -> Path:
        """Return the adapter's build/test root inside a pinned checkout."""
        return repo_dir

    def snapshot(self) -> dict[str, Any]:
        """Serializable adapter receipt persisted with each run."""
        return {
            "adapter_id": self.adapter_id,
            "display_name": self.display_name,
            "chain": self.chain,
            "languages": list(self.languages),
            "source_suffixes": list(self.source_suffixes),
            "expected_framework": self.expected_framework,
            "verifier_id": self.verifier_id,
            "poc_directory": self.poc_directory,
            "build_commands": list(self.build_commands),
            "poc_commands": list(self.poc_commands),
            "balanced_skills": list(self.balanced_skills),
            "deep_skills": list(self.deep_skills),
            "attack_worker_skills": list(self.attack_worker_skills),
            "discovery_skills": list(self.discovery_skills),
        }

    def prompt_context(self) -> str:
        return (
            f"Adapter: {self.display_name} (`{self.adapter_id}`). Languages: "
            f"{', '.join(self.languages)}. Evidence framework: {self.expected_framework}. "
            f"PoCs belong under `{self.poc_directory}/`. Build commands: "
            f"{'; '.join(self.build_commands)}. PoC commands: "
            f"{'; '.join(self.poc_commands)}. Target terminology: {self.terminology}."
        )

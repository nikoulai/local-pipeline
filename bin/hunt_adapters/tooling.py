"""Deterministic, source-derived tool choices for a pinned codebase.

This inventory never runs target code or assumes a tool is installed. The runner
may use a listed project tool only inside its existing offline sandbox and must
record an unavailable tool as a blocker rather than switching languages.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath
from typing import Any, Iterable


SUFFIX_LANGUAGES = {
    ".sol": "solidity", ".vy": "vyper", ".rs": "rust", ".go": "go",
    ".py": "python", ".ts": "typescript", ".tsx": "typescript",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript",
    ".java": "java", ".kt": "kotlin", ".c": "c", ".h": "c-cpp",
    ".cc": "c-cpp", ".cpp": "c-cpp", ".hpp": "c-cpp", ".cs": "csharp",
    ".swift": "swift", ".move": "move", ".cairo": "cairo",
    ".sway": "sway", ".rb": "ruby", ".php": "php",
    ".scala": "scala", ".zig": "zig", ".nim": "nim",
    ".clsp": "clvm", ".clvm": "clvm", ".fc": "func", ".func": "func",
    ".tact": "tact",
}

# A marker near a mapped source file makes a project tool a relevant candidate.
# It does not grant permission to execute a repository script or claim the binary exists.
PROJECT_TOOLS = (
    ("solidity", ("foundry.toml",), "forge"),
    ("rust", ("Cargo.toml",), "cargo"),
    ("go", ("go.mod",), "go"),
    ("python", ("pyproject.toml", "pytest.ini", "tox.ini"), "pytest"),
    ("typescript", ("package.json",), "package-manager"),
    ("javascript", ("package.json",), "node"),
    ("c", ("CMakeLists.txt",), "cmake"),
    ("c-cpp", ("CMakeLists.txt",), "cmake"),
    ("java", ("pom.xml",), "maven"),
    ("java", ("build.gradle", "build.gradle.kts"), "gradle"),
    ("kotlin", ("build.gradle", "build.gradle.kts"), "gradle"),
)
EVIDENCE_COMMANDS = {
    "pytest": "python3 -m pytest audit-tests -q",
    "cargo": "cargo test --manifest-path audit-tests/Cargo.toml --offline",
    "go": "go test ./audit-tests/...",
    "node": "node --test audit-tests",
}


def mapped_digest(files: Iterable[str]) -> str:
    encoded = json.dumps(sorted(set(files)), separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def languages_for(files: Iterable[str]) -> list[str]:
    return sorted({
        SUFFIX_LANGUAGES[PurePosixPath(path).suffix.lower()]
        for path in files if PurePosixPath(path).suffix.lower() in SUFFIX_LANGUAGES
    })


def _nearby_marker(source: str, names: tuple[str, ...], tracked: set[str]) -> str | None:
    parent = PurePosixPath(source).parent
    while True:
        for name in names:
            marker = (parent / name).as_posix()
            if marker in tracked:
                return marker
        if parent == PurePosixPath("."):
            return None
        parent = parent.parent


def build_tool_plan(*, adapter_id: str, mapped_files: Iterable[str],
                    tracked_files: Iterable[str]) -> dict[str, Any]:
    """Select relevant tool candidates from mapped source and tracked markers."""
    mapped = sorted(set(mapped_files))
    tracked = set(tracked_files)
    languages = languages_for(mapped)
    tools = []
    for language, markers, tool in PROJECT_TOOLS:
        if language not in languages:
            continue
        found = next((marker for source in mapped
                      if SUFFIX_LANGUAGES.get(PurePosixPath(source).suffix.lower()) == language
                      for marker in [_nearby_marker(source, markers, tracked)] if marker), None)
        if found:
            evidence_command = EVIDENCE_COMMANDS.get(tool)
            if tool == "go" and found != "go.mod":
                evidence_command = None
            tools.append({
                "language": language, "tool": tool, "marker": found,
                "evidence_command": evidence_command,
            })
    return {
        "schema_version": 1,
        "adapter_id": adapter_id,
        "mapped_files_sha256": mapped_digest(mapped),
        "languages": languages,
        "project_tools": tools,
        "allowed_evidence_commands": sorted({
            item["evidence_command"] for item in tools if item["evidence_command"]
        }),
        "selection_rule": "Tool candidates come from mapped source extensions and nearby tracked project markers; execution remains offline and evidence-gated.",
    }


def tool_plan_prompt(plan: dict[str, Any]) -> str:
    languages = ", ".join(plan["languages"]) or "unclassified source"
    candidates = ", ".join(f"{item['tool']} ({item['language']})" for item in plan["project_tools"]) or "none"
    return (
        f"Mapped source languages: {languages}. Relevant project tool candidates: {candidates}. "
        "Use a candidate only when the exact mapped task needs it and it exists in the offline "
        "sandbox. Do not fetch dependencies or execute unrelated repository scripts. Record "
        "unavailable tools and unverified paths as blockers."
    )


def select_evidence_command(audit_tests: Path, plan: dict[str, Any]) -> str | None:
    """Choose one unambiguous offline command only after matching PoC files exist."""
    if not audit_tests.is_dir() or audit_tests.is_symlink():
        return None
    allowed = set(plan.get("allowed_evidence_commands", []))
    candidates = []
    python = EVIDENCE_COMMANDS["pytest"]
    if python in allowed and any(
        path.is_file() and not path.is_symlink()
        for pattern in ("test_*.py", "*_test.py") for path in audit_tests.rglob(pattern)
    ):
        candidates.append(python)
    rust = EVIDENCE_COMMANDS["cargo"]
    if (
        rust in allowed
        and (audit_tests / "Cargo.toml").is_file()
        and not (audit_tests / "Cargo.toml").is_symlink()
        and any(path.is_file() and not path.is_symlink()
                for path in audit_tests.rglob("*.rs"))
    ):
        candidates.append(rust)
    go = EVIDENCE_COMMANDS["go"]
    if go in allowed and any(
        path.is_file() and not path.is_symlink() for path in audit_tests.rglob("*_test.go")
    ):
        candidates.append(go)
    node = EVIDENCE_COMMANDS["node"]
    if node in allowed and any(
        path.is_file() and not path.is_symlink()
        for pattern in ("*.test.js", "*.spec.js", "test_*.js", "*.test.mjs", "*.spec.mjs")
        for path in audit_tests.rglob(pattern)
    ):
        candidates.append(node)
    return candidates[0] if len(candidates) == 1 else None

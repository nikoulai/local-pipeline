"""Language-agnostic source-audit adapter.

Used for any in-scope repository that is not a Solidity/Foundry project. It carries no
toolchain assumptions of its own. The verifier (`generic-source-v1`) selects the
specific tool only when the generator's evidence needs it:

* Foundry PoCs (`audit-tests/**/*.sol`) in a Foundry project -> the existing offline
  Foundry verifier;
* a manifest-declared `build.verify_image` and a matching Python, Rust, Go, or JavaScript
  `audit-tests/` layout -> the corresponding fixed command in a networkless,
  resource-limited Podman container;
* a manifest-declared `build.verify_image` + `build.poc_command` -> that explicit
  command in the same container;
* otherwise the run is explicitly marked `unverified`: leads for human review only.
"""

from __future__ import annotations

from .base import AuditAdapter


GENERIC_SOURCE = AuditAdapter(
    adapter_id="generic-source",
    display_name="Generic source audit (any language)",
    chain="generic",
    languages=("any",),
    source_suffixes=(
        ".sol", ".vy", ".rs", ".go", ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".java", ".kt",
        ".c", ".cc", ".cpp", ".h", ".hpp", ".cs", ".swift", ".move", ".cairo", ".sway", ".rb",
        ".php", ".scala", ".zig", ".nim", ".proto", ".clsp", ".clvm", ".fc", ".func", ".tact",
    ),
    default_include=("**/*",),
    default_exclude=(
        ".git/**", "node_modules/**", "vendor/**", "third_party/**", "target/**", "dist/**",
        "build/**", "**/*_test.go", "**/test/**", "**/tests/**", "**/testdata/**",
        "**/*.pb.go", "**/*.pulsar.go", "**/mocks/**", "docs/**", "lib/**",
    ),
    expected_framework="generic",
    verifier_id="generic-source-v1",
    poc_directory="audit-tests",
    build_commands=(),
    poc_commands=(),
    balanced_skills=("hunt-source", "security-audit", "raptor-loop-hunt"),
    deep_skills=("hunt-source", "security-audit", "raptor-loop-hunt", "x-ray", "define-goal", "goal-prompt"),
    attack_worker_skills=("hunt-source", "raptor-loop-hunt", "security-audit"),
    discovery_skills=("hunt-source", "x-ray", "security-audit"),
    terminology=(
        "entry points (public API, RPC/message handlers, parsers, CLI, network and consensus "
        "boundaries), trust boundaries, attacker-controlled input, state transitions, "
        "authorization, resource accounting and the target language's own failure modes "
        "(for example panics, unchecked arithmetic, memory safety, injection, deserialization). "
        "Use the repository's own build and test tooling for evidence"
    ),
)

__all__ = ["GENERIC_SOURCE"]

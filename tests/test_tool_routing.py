from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))

import huntctl  # noqa: E402
import hunt_goals  # noqa: E402
import hunt_questions  # noqa: E402
from hunt_adapters.tooling import build_tool_plan, select_evidence_command  # noqa: E402


def git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


class ToolRoutingTests(unittest.TestCase):
    def test_local_default_uses_foundry_only_for_pure_foundry_source(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git(root, "init", "-q")
            git(root, "config", "user.name", "Test")
            git(root, "config", "user.email", "test@example.invalid")
            (root / "src").mkdir()
            (root / "foundry.toml").write_text("[profile.default]\n")
            (root / "src" / "Vault.sol").write_text("contract Vault {}\n")
            git(root, "add", ".")
            git(root, "commit", "-q", "-m", "foundry")
            self.assertEqual(huntctl.build_local_manifest(root)["adapter"], "evm-foundry")

            (root / "src" / "helper.py").write_text("def helper(): return 1\n")
            git(root, "add", ".")
            git(root, "commit", "-q", "-m", "mixed")
            manifest = huntctl.build_local_manifest(
                root, verify_image="localhost/source-tests:1",
                poc_command="python3 -m pytest audit-tests -q",
            )
            self.assertEqual(manifest["adapter"], "generic-source")
            self.assertEqual(manifest["build"]["verify_image"], "localhost/source-tests:1")
            self.assertIn("python3 -m pytest audit-tests -q", manifest["build"]["allowed_local_commands"])

    def test_inferred_foundry_without_marker_reconciles_to_generic(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git(root, "init", "-q")
            (root / "Vault.sol").write_text("contract Vault {}\n")
            git(root, "add", ".")
            manifest = {
                "adapter": "evm-foundry", "chain": "evm",
                "resolution": {"adapter_selection": "auto"},
                "build": {
                    "expected_framework": "foundry",
                    "allowed_local_commands": list(huntctl.EVM_FOUNDRY.build_commands),
                },
            }
            self.assertEqual(huntctl.reconcile_auto_adapter(manifest, root), "generic-source")
            self.assertEqual(manifest["chain"], "generic")
            self.assertEqual(manifest["build"]["allowed_local_commands"], [])
            manifest["adapter"] = "evm-foundry"
            manifest["chain"] = "evm"
            manifest["build"]["expected_framework"] = "foundry"
            manifest["resolution"]["adapter_selection"] = "operator_override"
            self.assertIsNone(huntctl.reconcile_auto_adapter(manifest, root))

    def test_generic_auto_promotes_only_mapped_foundry_source(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git(root, "init", "-q")
            (root / "src").mkdir()
            (root / "src" / "Vault.sol").write_text("contract Vault {}\n")
            (root / "foundry.toml").write_text("[profile.default]\n")
            (root / "app.py").write_text("def app(): return 1\n")
            git(root, "add", ".")
            manifest = {
                "adapter": "generic-source", "chain": "generic",
                "resolution": {"adapter_selection": "auto"},
                "scope": {"files": ["src/Vault.sol", "app.py"]},
                "build": {"expected_framework": "generic", "allowed_local_commands": []},
            }
            self.assertIsNone(huntctl.reconcile_auto_adapter(manifest, root))
            manifest["scope"]["files"] = ["src/Vault.sol"]
            self.assertEqual(huntctl.reconcile_auto_adapter(manifest, root), "evm-foundry")
            self.assertEqual(manifest["build"]["expected_framework"], "foundry")

    def test_plan_uses_only_mapped_languages_and_nearby_markers(self) -> None:
        plan = build_tool_plan(
            adapter_id="generic-source",
            mapped_files=["apps/api/src/main.py", "services/worker/src/lib.rs"],
            tracked_files=[
                "apps/api/pyproject.toml", "apps/api/src/main.py",
                "services/worker/Cargo.toml", "services/worker/src/lib.rs",
                "unrelated/go.mod", "unrelated/main.go",
            ],
        )
        self.assertEqual(plan["languages"], ["python", "rust"])
        self.assertEqual([item["tool"] for item in plan["project_tools"]], ["cargo", "pytest"])
        self.assertNotIn("go test ./audit-tests/...", plan["allowed_evidence_commands"])

    def test_auto_command_requires_one_matching_test_layout(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "audit-tests"
            root.mkdir()
            plan = build_tool_plan(
                adapter_id="generic-source", mapped_files=["src/app.py"],
                tracked_files=["pyproject.toml", "src/app.py"],
            )
            self.assertIsNone(select_evidence_command(root, plan))
            (root / "test_behavior.py").write_text("def test_behavior(): assert True\n")
            self.assertEqual(
                select_evidence_command(root, plan), "python3 -m pytest audit-tests -q",
            )
            plan["allowed_evidence_commands"].append(
                "cargo test --manifest-path audit-tests/Cargo.toml --offline"
            )
            (root / "Cargo.toml").write_text("[package]\nname='test'\nversion='0.1.0'\n")
            self.assertEqual(select_evidence_command(root, plan), "python3 -m pytest audit-tests -q")
            (root / "tests").mkdir()
            (root / "tests" / "behavior.rs").write_text("#[test] fn behavior() {}\n")
            self.assertIsNone(select_evidence_command(root, plan))

    def test_javascript_uses_node_test_without_package_scripts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "audit-tests"
            root.mkdir()
            (root / "behavior.test.js").write_text("// source-only test fixture\n")
            js = build_tool_plan(
                adapter_id="generic-source", mapped_files=["src/app.js"],
                tracked_files=["package.json", "src/app.js"],
            )
            self.assertEqual(select_evidence_command(root, js), "node --test audit-tests")
            ts = build_tool_plan(
                adapter_id="generic-source", mapped_files=["src/app.ts"],
                tracked_files=["package.json", "src/app.ts"],
            )
            self.assertIsNone(select_evidence_command(root, ts))

    def test_mapped_solidity_adds_specialist_only_for_solidity(self) -> None:
        plain = {"adapter": "generic-source", "chain": "generic", "scope": {"files": ["src/app.py"]}}
        self.assertNotIn("solidity-auditor", huntctl.adapter_for_manifest(plain).balanced_skills)
        mixed = {"adapter": "generic-source", "chain": "generic", "scope": {"files": ["src/app.py", "contracts/Vault.sol"]}}
        self.assertIn("solidity-auditor", huntctl.adapter_for_manifest(mixed).balanced_skills)
        self.assertNotIn("fizz", huntctl.adapter_for_manifest(mixed).deep_skills)
        mixed["tool_plan"] = build_tool_plan(
            adapter_id="generic-source", mapped_files=mixed["scope"]["files"],
            tracked_files=["src/app.py", "contracts/Vault.sol", "foundry.toml"],
        )
        self.assertIn("fizz", huntctl.adapter_for_manifest(mixed).deep_skills)

    def test_foundry_work_only_for_mapped_solidity_project(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("def app(): return 1\n")
            (root / "contracts").mkdir()
            (root / "contracts" / "foundry.toml").write_text("[profile.default]\n")
            (root / "contracts" / "Vault.sol").write_text("contract Vault {}\n")
            manifest = {
                "scope": {"files": ["app.py"]},
                "tool_plan": build_tool_plan(
                    adapter_id="generic-source", mapped_files=["app.py"],
                    tracked_files=["app.py", "contracts/foundry.toml", "contracts/Vault.sol"],
                ),
            }
            self.assertIsNone(huntctl.mapped_foundry_root(manifest, root))
            artifacts = root / "artifacts"
            artifacts.mkdir()
            with mock.patch.object(huntctl, "prepare_dependencies") as prepare:
                huntctl.prepare_adapter_dependencies(
                    huntctl.GENERIC_SOURCE, root, artifacts, project_dir=root, manifest=manifest,
                )
            prepare.assert_not_called()
            manifest["scope"]["files"] = ["contracts/Vault.sol"]
            manifest["tool_plan"] = build_tool_plan(
                adapter_id="generic-source", mapped_files=["contracts/Vault.sol"],
                tracked_files=["app.py", "contracts/foundry.toml", "contracts/Vault.sol"],
            )
            self.assertEqual(huntctl.mapped_foundry_root(manifest, root), root / "contracts")

    def test_generic_prompts_do_not_claim_evm_or_foundry_tools(self) -> None:
        manifest = {
            "schema_version": 1, "adapter": "generic-source", "chain": "generic",
            "name": "demo", "scope": {"files": ["src/app.py"], "include": ["src/app.py"]},
            "build": {"expected_framework": "generic"},
            "authorization": {"testing_mode": "source-only"},
            "repository": {"url": "https://example.invalid/demo", "commit": "a" * 40},
        }
        discovery = huntctl.discovery_prompt(manifest, workspace="/workspace", preserve_threat_model=False)
        cloudflare = huntctl.cloudflare_discovery_prompt(manifest, workspace="/workspace")
        generator = huntctl.generator_prompt(manifest, "a" * 40, "b" * 40, "balanced")
        self.assertIn("hunt-source skill", generator)
        self.assertNotIn("concrete EVM entry points", cloudflare)
        self.assertIn("cross-module calls", discovery)
        self.assertNotIn("forge build", huntctl.verifier_note({"verifier_id": "chia-simulator-offline-v1"}))
        questions = hunt_questions.question_architect_prompt(
            manifest=manifest, mode="balanced", workspace="/workspace", adapter_context="generic",
        )
        self.assertIn("A parser, library, CLI, or service need not hold assets", questions)
        self.assertIn("Use only outcomes applicable to the mapped target", questions)
        goals = hunt_goals.goal_architect_prompt(
            manifest=manifest, workspace="/workspace", adapter_context="generic",
            question_catalog={"attacker_model": {}, "protocol_breaking_questions": [], "surface_map": []},
            max_candidates=1,
        )
        self.assertIn("do not invent blockchain mechanics", goals)

    def test_attach_plan_allows_only_selected_commands(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git(root, "init", "-q")
            (root / "pyproject.toml").write_text("[project]\nname='demo'\n")
            (root / "app.py").write_text("def answer(): return 42\n")
            (root / "worker.go").write_text("package worker\n")
            (root / "go.mod").write_text("module example.invalid/worker\n")
            git(root, "add", ".")
            manifest = {
                "adapter": "generic-source", "chain": "generic",
                "scope": {"files": ["app.py"]},
                "build": {"expected_framework": "generic", "allowed_local_commands": []},
            }
            plan = huntctl.attach_tool_plan(manifest, root)
            self.assertEqual(plan["languages"], ["python"])
            self.assertEqual(manifest["build"]["allowed_local_commands"], [
                "python3 -m pytest audit-tests -q",
            ])
            self.assertNotIn("go", huntctl.adapter_prompt_context(manifest))

    def test_generic_verifier_routes_source_derived_command_offline(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tests = root / "audit-tests"
            tests.mkdir()
            (tests / "test_behavior.py").write_text("def test_behavior(): assert True\n")
            artifacts = root / "artifacts"
            artifacts.mkdir()
            plan = build_tool_plan(
                adapter_id="generic-source", mapped_files=["src/app.py"],
                tracked_files=["pyproject.toml", "src/app.py"],
            )
            manifest = {"build": {"verify_image": "localhost/python-test:1"}, "tool_plan": plan}
            with mock.patch.object(huntctl.subprocess, "run") as runner:
                runner.return_value.returncode = 0
                result = huntctl.run_generic_verifier(
                    root, artifacts, {}, changed=False, project_dir=root, manifest=manifest,
                )
            argv = runner.call_args.args[0]
            self.assertIn("--network=none", argv)
            self.assertIn("--pull=never", argv)
            self.assertEqual(argv[-3:], ["sh", "-c", "python3 -m pytest audit-tests -q"])
            self.assertEqual(result["command_selection"], "source-derived")
            self.assertEqual(result["result"], "poc_evidence")
            self.assertTrue((artifacts / "poc-results.json").is_file())


if __name__ == "__main__":
    unittest.main()

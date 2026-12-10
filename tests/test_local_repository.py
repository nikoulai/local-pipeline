from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))

import huntctl  # noqa: E402


def git(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        text=True,
        capture_output=True,
    )
    return completed.stdout.strip()


class LocalRepositoryTests(unittest.TestCase):
    def make_repository(self, root: Path) -> Path:
        repo = root / "demo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        git(repo, "config", "user.name", "Local Test")
        git(repo, "config", "user.email", "local@example.invalid")
        git(repo, "config", "commit.gpgsign", "false")
        (repo / "src").mkdir()
        (repo / "src" / "app.py").write_text("def answer():\n    return 42\n")
        git(repo, "add", "src/app.py")
        git(repo, "commit", "-q", "-m", "initial")
        return repo

    def test_clean_repository_is_pinned_by_commit_and_tree(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = self.make_repository(Path(directory))
            snapshot = huntctl.inspect_local_repository(repo)
            self.assertEqual(snapshot["source_path"], str(repo.resolve()))
            self.assertEqual(snapshot["commit"], git(repo, "rev-parse", "HEAD"))
            self.assertEqual(snapshot["tree"], git(repo, "rev-parse", "HEAD^{tree}"))

    def test_dirty_and_untracked_worktrees_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = self.make_repository(Path(directory))
            (repo / "src" / "app.py").write_text("changed\n")
            with self.assertRaisesRegex(SystemExit, "worktree must be clean"):
                huntctl.inspect_local_repository(repo)

            git(repo, "restore", "src/app.py")
            (repo / "untracked.txt").write_text("not pinned\n")
            with self.assertRaisesRegex(SystemExit, "worktree must be clean"):
                huntctl.inspect_local_repository(repo)

    def test_subdirectory_and_escaping_symlink_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = self.make_repository(Path(directory))
            with self.assertRaisesRegex(SystemExit, "Git worktree root"):
                huntctl.inspect_local_repository(repo / "src")

            outside = Path(directory) / "outside.txt"
            outside.write_text("secret\n")
            os.symlink("../../outside.txt", repo / "src" / "escape")
            git(repo, "add", "src/escape")
            git(repo, "commit", "-q", "-m", "escaping symlink")
            with self.assertRaisesRegex(SystemExit, "symlink escapes"):
                huntctl.inspect_local_repository(repo)

    def test_manifest_validation_and_prompt_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = self.make_repository(Path(directory))
            with mock.patch.object(huntctl, "LOCAL_MODE", True):
                manifest = huntctl.build_local_manifest(
                    repo, name="demo", adapter_id="generic-source",
                    include=["src/**"],
                )
                huntctl.validate(manifest)
            self.assertEqual(manifest["repository"]["acquisition"]["kind"], "local")
            self.assertEqual(manifest["scope"]["include"], ["src/**"])
            prompt_manifest = huntctl.manifest_for_prompt(manifest)
            encoded = json.dumps(prompt_manifest)
            self.assertNotIn(str(repo.resolve()), encoded)
            self.assertNotIn("source_path", encoded)
            self.assertIn("local-git://", encoded)

    def test_goal_program_config_and_generated_goal_validate(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = self.make_repository(Path(directory))
            manifest = huntctl.build_local_manifest(repo, adapter_id="generic-source")
            manifest["goal_program"] = {
                "enabled": True, "max_candidates": 3, "max_turns": 5,
            }
            manifest["generated_security_goal"] = {
                "id": "goal-001",
                "surface": "surface-001",
                "goal_condition": "/goal Demonstrate one invalid transition. If blocked, stop after 5 turns.",
                "max_turns": 5,
                "origin": "goal_program",
                "catalog_sha256": "a" * 64,
                "question_refs": ["mq-001"],
            }
            with mock.patch.object(huntctl, "LOCAL_MODE", True):
                huntctl.validate(manifest)
            self.assertEqual(huntctl.active_security_goal(manifest)["id"], "goal-001")

            manifest["security_goal"] = {
                "id": "operator-goal", "surface": "src/app.py",
                "goal_condition": "Demonstrate the operator outcome.",
                "context_dir": "/tmp/operator-context", "max_turns": 4,
            }
            with mock.patch.object(huntctl, "LOCAL_MODE", True):
                with self.assertRaisesRegex(SystemExit, "cannot contain both"):
                    huntctl.validate(manifest)

    def test_goal_program_config_rejects_lane_expanding_or_unknown_controls(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = self.make_repository(Path(directory))
            manifest = huntctl.build_local_manifest(repo, adapter_id="generic-source")
            manifest["goal_program"] = {"enabled": True, "lane_count": 2}
            with mock.patch.object(huntctl, "LOCAL_MODE", True):
                with self.assertRaisesRegex(SystemExit, "unsupported fields"):
                    huntctl.validate(manifest)

    def test_file_repository_is_rejected_without_local_acquisition(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = self.make_repository(Path(directory))
            snapshot = huntctl.inspect_local_repository(repo)
            manifest = huntctl.build_local_manifest(repo, adapter_id="generic-source")
            manifest["repository"].pop("acquisition")
            manifest["repository"]["url"] = repo.resolve().as_uri()
            manifest["authorization"]["source_url"] = repo.resolve().as_uri()
            with mock.patch.object(huntctl, "LOCAL_MODE", True):
                with self.assertRaisesRegex(SystemExit, "HTTPS"):
                    huntctl.validate(manifest)
            self.assertRegex(snapshot["commit"], r"^[0-9a-f]{40}$")

    def test_acquisition_pins_head_and_retains_bounded_source_history(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo = self.make_repository(root)
            (repo / "src" / "app.py").write_text("def answer():\n    return 43\n")
            git(repo, "add", "src/app.py")
            git(repo, "commit", "-q", "-m", "change answer")
            manifest = huntctl.build_local_manifest(repo, adapter_id="generic-source")
            destination = root / "run" / "repo"
            artifacts = root / "run" / "artifacts"
            artifacts.mkdir(parents=True)
            with mock.patch.object(huntctl, "LOCAL_MODE", True):
                actual, tree = huntctl.acquire_repository(
                    manifest=manifest, repo_dir=destination, artifacts=artifacts,
                )
            self.assertEqual(actual, manifest["repository"]["commit"])
            self.assertEqual(tree, manifest["repository"]["tree"])
            self.assertEqual((destination / "src" / "app.py").read_text(), "def answer():\n    return 43\n")
            self.assertEqual(git(destination, "rev-list", "--count", "HEAD"), "2")
            receipt = json.loads((artifacts / "acquisition.json").read_text())
            self.assertEqual(receipt["kind"], "local")
            self.assertEqual(receipt["tree"], tree)
            self.assertEqual(receipt["history_depth"], huntctl.source_history_depth())
            narrowed, mapping = huntctl.map_repository_scope(
                manifest=manifest, repo_dir=destination, artifacts=artifacts,
            )
            self.assertEqual(mapping["selection"], "all_candidates")
            self.assertEqual(narrowed["scope"]["include"], ["src/app.py"])

    def test_source_history_depth_is_bounded(self) -> None:
        for value in ("1", "257", "not-a-number"):
            with self.subTest(value=value), mock.patch.dict(
                os.environ, {"HUNT_SOURCE_HISTORY_DEPTH": value}, clear=False,
            ):
                with self.assertRaisesRegex(SystemExit, "integer from 2 through 256"):
                    huntctl.source_history_depth()

    def test_acquisition_rejects_a_changed_head(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo = self.make_repository(root)
            manifest = huntctl.build_local_manifest(repo, adapter_id="generic-source")
            (repo / "src" / "app.py").write_text("def answer():\n    return 43\n")
            git(repo, "add", "src/app.py")
            git(repo, "commit", "-q", "-m", "changed head")
            artifacts = root / "run" / "artifacts"
            artifacts.mkdir(parents=True)
            with mock.patch.object(huntctl, "LOCAL_MODE", True):
                with self.assertRaisesRegex(SystemExit, "changed after manifest creation"):
                    huntctl.acquire_repository(
                        manifest=manifest,
                        repo_dir=root / "run" / "repo",
                        artifacts=artifacts,
                    )

    def test_local_history_is_unavailable_without_network_research(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo = self.make_repository(root)
            manifest = huntctl.build_local_manifest(repo, adapter_id="generic-source")
            artifacts = root / "artifacts"
            artifacts.mkdir()
            with mock.patch.object(
                huntctl, "run_question_history_research",
                side_effect=AssertionError("networked history must not run"),
            ):
                history = huntctl.question_history_for_manifest(
                    manifest=manifest, artifacts=artifacts,
                )
            self.assertEqual(history["status"], "unavailable")
            self.assertIn("run-local", history["limitations"][0])
            self.assertEqual(
                history["repository"],
                f"local-git://{manifest['repository']['tree']}",
            )
            self.assertNotIn(str(repo.resolve()), json.dumps(history))
            self.assertTrue((artifacts / "question-history.json").is_file())

    def test_parser_exposes_explicit_run_local_command(self) -> None:
        args = huntctl.parser().parse_args([
            "run-local", "/tmp/repo", "--adapter", "generic-source",
            "--include", "src/**",
        ])
        self.assertEqual(args.command, "run-local")
        self.assertEqual(args.local_dir, "/tmp/repo")
        self.assertEqual(args.include, ["src/**"])
        self.assertIs(args.func, huntctl.cmd_run_local)

    def test_run_local_persists_manifest_then_delegates_to_normal_run(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo = self.make_repository(root)
            manifests = root / "state" / "manifests"
            args = huntctl.parser().parse_args([
                "run-local", str(repo), "--adapter", "generic-source",
                "--include", "src/**",
            ])
            delegated: list[object] = []
            with (
                mock.patch.object(huntctl, "LOCAL_MODE", True),
                mock.patch.object(huntctl, "MANIFESTS", manifests),
                mock.patch.object(huntctl, "cmd_run", side_effect=lambda value: delegated.append(value)),
                mock.patch("builtins.print"),
            ):
                huntctl.cmd_run_local(args)
            self.assertEqual(delegated, [args])
            manifest_path = Path(args.target)
            self.assertTrue(manifest_path.is_file())
            manifest = json.loads(manifest_path.read_text())
            self.assertEqual(manifest["repository"]["commit"], git(repo, "rev-parse", "HEAD"))
            self.assertEqual(manifest["scope"]["include"], ["src/**"])


if __name__ == "__main__":
    unittest.main()

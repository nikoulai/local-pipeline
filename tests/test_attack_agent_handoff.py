from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))

import huntctl  # noqa: E402
from huntctl import (  # noqa: E402
    attack_agent_result_correction_prompt,
    attack_agent_planner_correction_prompt,
    attack_agent_planner_prompt,
    checkpoint_pass_skipped,
    normalize_attack_agent_handoff,
    solidity_symbol_key,
)


class AttackAgentHandoffTests(unittest.TestCase):
    def test_provider_preamble_is_removed(self) -> None:
        heading = "# Independent attack-agent handoff"
        text = f"I'll inspect the workspace.{heading}\n\nUNVERIFIED LEAD"
        self.assertEqual(
            normalize_attack_agent_handoff(text),
            f"{heading}\n\nUNVERIFIED LEAD",
        )

    def test_missing_heading_fails_closed(self) -> None:
        with self.assertRaisesRegex(SystemExit, "required handoff heading"):
            normalize_attack_agent_handoff("The integration returned prose only.")


class CheckpointSkipTests(unittest.TestCase):
    def test_initial_pass_cannot_be_adaptive_skipped(self) -> None:
        with self.assertRaisesRegex(SystemExit, "initial attack-agent pass cannot"):
            checkpoint_pass_skipped("initial", {"adaptive_skip": True})
        self.assertTrue(checkpoint_pass_skipped("subtle", {"adaptive_skip": True}))
        self.assertFalse(checkpoint_pass_skipped("initial", {"adaptive_skip": False}))


class AttackPlannerPromptTests(unittest.TestCase):
    def test_planner_is_bounded_to_synthesis_after_discovery(self) -> None:
        manifest = {
            "adapter": "generic-source",
            "chain": "generic",
            "scope": {"include": ["src/main.rs"]},
        }
        prompt = attack_agent_planner_prompt(
            manifest, "balanced", workspace="/tmp/workspace",
        )
        self.assertIn("Discovery is already complete", prompt)
        self.assertIn("eight repository read/search tool calls", prompt)
        self.assertIn("complete JSON object under 20,000 bytes", prompt)
        self.assertIn("Always return an empty `deferred` list", prompt)
        self.assertIn("every task must name at least one", prompt)
        self.assertIn("omit that task", prompt)

    def test_planner_correction_generalizes_validator_error(self) -> None:
        prompt = attack_agent_planner_correction_prompt(
            "ORIGINAL",
            SystemExit(
                "error: attack-agent plan tasks[16].question_ids must be a non-empty string list"
            ),
        )
        self.assertTrue(prompt.startswith("ORIGINAL"))
        self.assertIn("every task or object of the same type", prompt)
        self.assertIn("Every retained task must have at least one relevant", prompt)
        self.assertIn("tasks[16].question_ids", prompt)

    def test_generic_and_solidity_qualified_symbols_reconcile(self) -> None:
        self.assertEqual(
            solidity_symbol_key("ServiceBuilder::sync_sent_transaction(&mut self)"),
            solidity_symbol_key("sync_sent_transaction"),
        )
        self.assertEqual(
            solidity_symbol_key("SimpleAuction.bid(bytes32)"),
            solidity_symbol_key("bid(bytes32) payable"),
        )

    def test_worker_followups_forbid_sequential_single_line_reads(self) -> None:
        prompt = huntctl.attack_agent_followup_prompt("subtle", {
            "action": "investigate",
            "experiments": [{
                "question_id": "qi-001",
                "mechanism_id": "mechanism.one",
                "gate": "attacker_control",
                "source_receipts": ["src/builder.rs:get_blocks:10-20"],
                "instruction": "Trace the constrained caller to the sink.",
                "required_evidence": ["caller-to-sink trace"],
            }],
        })
        self.assertIn("at most 12 repository read/search tool calls", prompt)
        self.assertIn("never issue sequential one-line reads", prompt)
        self.assertIn("does not permit skipping a mapped enforcement point", prompt)
        self.assertIn("attacker_control", prompt)
        self.assertIn("mechanism.one", prompt)
        self.assertIn("do not perform a generic subtlety", prompt)

        initial = huntctl.attack_agent_initial_prompt(
            {
                "id": "bs-001",
                "kind": "break_surface",
                "module": "builder",
                "title": "boundary",
                "question_ids": ["qi-001"],
                "targets": [{"path": "src/builder.rs", "symbol": "get_blocks"}],
                "related_context_targets": [],
                "anchor": {"type": "synthetic", "text": "boundary", "evidence": []},
                "attacker": {"capabilities": ["control input"], "non_capabilities": ["forge proof"]},
            },
            {
                "authorization": {"source_url": "local-git://tree"},
                "repository": {"commit": "a" * 40},
            },
            workspace="/tmp/workspace",
        )
        self.assertIn("at most 24 repository read/search tool calls", initial)
        self.assertIn("Never read a file one line at a time", initial)


class AttackWorkerCorrectionTests(unittest.TestCase):
    def test_worker_correction_is_same_session_and_explicitly_receipted(self) -> None:
        calls = []

        def fake_run_agent_prompt(**kwargs):
            calls.append(kwargs)
            Path(kwargs["usage_path"]).write_text(json.dumps({"session_id": "session-1"}))
            return {"session_id": "session-1"}

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            work = root / "work"
            work.mkdir()
            with (
                mock.patch.object(huntctl, "run_agent_prompt", side_effect=fake_run_agent_prompt),
                mock.patch.object(
                    huntctl, "parse_attack_agent_result",
                    side_effect=[
                        SystemExit(
                            "error: question_receipts[0].falsification exceeds 500 characters"
                        ),
                        {"pass": "initial", "question_receipts": []},
                    ],
                ),
            ):
                result, session_id, corrections = huntctl.run_validated_attack_agent_pass(
                    prompt="ORIGINAL WORKER PROMPT",
                    pass_name="initial",
                    task_id="ef-001",
                    task_artifacts=root,
                    work_dir=work,
                    env={},
                    channel=object(),
                    skills=("audit",),
                    question_catalog={"questions": []},
                    question_ids={"qi-001"},
                    source_root=root,
                )

            self.assertEqual(result["pass"], "initial")
            self.assertEqual(session_id, "session-1")
            self.assertEqual(corrections, 1)
            self.assertIsNone(calls[0]["session_id"])
            self.assertEqual(calls[0]["skills"], ("audit",))
            self.assertEqual(calls[1]["session_id"], "session-1")
            self.assertEqual(calls[1]["skills"], ())
            correction = (root / "initial-validation-correction-prompt.txt").read_text()
            self.assertIn("same lane", correction)
            self.assertIn("at or below 500", correction)
            receipt = json.loads(
                (root / "initial-validation-correction-phase-receipt.json").read_text()
            )
            self.assertEqual(receipt["role"], "attack_worker")
            self.assertEqual(receipt["model"], huntctl.ATTACK_AGENT_MODEL)

    def test_worker_correction_does_not_expand_scope(self) -> None:
        prompt = attack_agent_result_correction_prompt(
            "initial", SystemExit("error: a receipt field is invalid")
        )
        self.assertIn("Do not add a question, candidate, mechanism, source path, or audit lane", prompt)
        self.assertIn("every same-type field", prompt)
        self.assertIn("active candidate", prompt)
        self.assertIn("match surviving receipts exactly", prompt)
        self.assertIn("every mapped enforcement point", prompt)

    def test_worker_allows_three_bounded_same_session_corrections(self) -> None:
        calls = []

        def fake_run_agent_prompt(**kwargs):
            calls.append(kwargs)
            Path(kwargs["usage_path"]).write_text(json.dumps({"session_id": "session-1"}))
            return {"session_id": "session-1"}

        validation_results = [
            SystemExit("error: first deterministic error"),
            SystemExit("error: second deterministic error"),
            SystemExit("error: third deterministic error"),
            {"pass": "initial", "question_receipts": []},
        ]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            work = root / "work"
            work.mkdir()
            with (
                mock.patch.object(huntctl, "run_agent_prompt", side_effect=fake_run_agent_prompt),
                mock.patch.object(
                    huntctl, "parse_attack_agent_result", side_effect=validation_results,
                ),
            ):
                _, session_id, corrections = huntctl.run_validated_attack_agent_pass(
                    prompt="ORIGINAL WORKER PROMPT",
                    pass_name="initial",
                    task_id="bs-001",
                    task_artifacts=root,
                    work_dir=work,
                    env={},
                    channel=object(),
                    skills=("audit",),
                    question_catalog={"questions": []},
                    question_ids={"qi-001"},
                    source_root=root,
                )

        self.assertEqual(corrections, 3)
        self.assertEqual(session_id, "session-1")
        self.assertEqual(len(calls), 4)
        self.assertIsNone(calls[0]["session_id"])
        self.assertTrue(all(call["session_id"] == "session-1" for call in calls[1:]))
        self.assertEqual(calls[0]["skills"], ("audit",))
        self.assertTrue(all(call["skills"] == () for call in calls[1:]))

    def test_daybreak_correction_is_fresh_context_bounded_and_receipted(self) -> None:
        calls = []

        def fake_run_daybreak(prompt, *, output_path, log_path, **kwargs):
            calls.append({"prompt": prompt, "output_path": output_path, **kwargs})
            output_path.write_text('{"pass":"daybreak","draft":true}')
            log_path.write_text(
                "exec\ncommand in /workspace\n succeeded in 1ms:\nsource inspected\n"
            )
            return output_path.read_text()

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with (
                mock.patch.object(huntctl, "run_daybreak", side_effect=fake_run_daybreak),
                mock.patch.object(
                    huntctl, "parse_attack_agent_result",
                    side_effect=[
                        SystemExit("error: surviving candidates require source evidence"),
                        {"pass": "daybreak", "question_receipts": []},
                    ],
                ),
            ):
                result, corrections = huntctl.run_validated_daybreak_attack_agent_pass(
                    prompt="ORIGINAL DAYBREAK LANE PROMPT",
                    task_id="bs-003",
                    task_artifacts=root,
                    question_catalog={"questions": []},
                    question_ids={"qi-001"},
                    source_root=root,
                )

            self.assertEqual(result["pass"], "daybreak")
            self.assertEqual(corrections, 1)
            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[0]["prompt"], "ORIGINAL DAYBREAK LANE PROMPT")
            self.assertIn("ORIGINAL DAYBREAK LANE PROMPT", calls[1]["prompt"])
            self.assertIn("Rejected untrusted draft", calls[1]["prompt"])
            self.assertIn("full workspace-relative", calls[1]["prompt"])
            self.assertIn("surviving candidates require source evidence", calls[1]["prompt"])
            receipt = json.loads(
                (root / "daybreak-validation-correction-phase-receipt.json").read_text()
            )
            self.assertEqual(receipt["runner"], "codex")
            self.assertEqual(receipt["provider"], "openai-chatgpt")
            self.assertEqual(receipt["model"], huntctl.DAYBREAK_MODEL)
            self.assertEqual(receipt["correction_attempt"], 1)


class DaybreakSandboxTests(unittest.TestCase):
    def test_continuation_reuses_only_complete_validated_daybreak_plan_review(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            checkpoint = root / "checkpoint"
            source = checkpoint / "artifacts" / "attack-agents"
            target = root / "target"
            source.mkdir(parents=True)
            target.mkdir()
            (source / "daybreak-plan-prompt.txt").write_text("inspect source\n")
            (source / "daybreak-plan-review.md").write_text(
                "# Daybreak attack-plan review\nsource-backed review\n"
            )
            (source / "daybreak-plan.log").write_text(
                "exec\ncommand in /workspace\n succeeded in 2ms:\nsource inspected\n"
            )

            review = huntctl.reuse_daybreak_plan_review(
                checkpoint_source=checkpoint, artifact_root=target,
            )

            self.assertEqual(
                review, "# Daybreak attack-plan review\nsource-backed review",
            )
            for filename in (
                "daybreak-plan-prompt.txt",
                "daybreak-plan-review.md",
                "daybreak-plan.log",
            ):
                self.assertEqual(
                    (target / filename).read_bytes(), (source / filename).read_bytes(),
                )

    def test_continuation_rejects_partial_daybreak_plan_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            checkpoint = root / "checkpoint"
            source = checkpoint / "artifacts" / "attack-agents"
            target = root / "target"
            source.mkdir(parents=True)
            target.mkdir()
            (source / "daybreak-plan-review.md").write_text(
                "# Daybreak attack-plan review\n"
            )

            with self.assertRaisesRegex(SystemExit, "provenance is incomplete"):
                huntctl.reuse_daybreak_plan_review(
                    checkpoint_source=checkpoint, artifact_root=target,
                )

    def test_daybreak_uses_a_private_home_without_operator_ssh_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            daybreak_home = Path(temporary) / "daybreak-home"
            with mock.patch.object(huntctl, "DAYBREAK_HOME", daybreak_home):
                environment = huntctl._daybreak_env()

            self.assertEqual(environment["HOME"], str(daybreak_home))
            self.assertEqual(environment["CODEX_HOME"], str(huntctl.CODEX_HOME))
            self.assertEqual(daybreak_home.stat().st_mode & 0o777, 0o700)
            self.assertNotEqual(environment["HOME"], str(huntctl.USER_HOME))

    def test_daybreak_rejects_operator_ssh_material_in_sandbox_home(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            daybreak_home = Path(temporary) / "daybreak-home"
            (daybreak_home / ".ssh").mkdir(parents=True)
            with (
                mock.patch.object(huntctl, "DAYBREAK_HOME", daybreak_home),
                self.assertRaisesRegex(SystemExit, "must not contain SSH credentials"),
            ):
                huntctl._daybreak_env()

    def test_daybreak_bubblewrap_failure_cannot_be_accepted_as_a_review(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            log_path = Path(temporary) / "daybreak.log"
            log_path.write_text(
                "exec\ncommand exited 1 in 2ms:\n"
                "bwrap: Can't mkdir /root/.ssh: Read-only file system\n"
            )
            with self.assertRaisesRegex(SystemExit, "sandbox failed to initialize"):
                huntctl.validate_daybreak_runtime_log(log_path)

            log_path.write_text(
                "source contained `bwrap: old failure` as historical data\n"
                "exec\ncommand in /workspace\n succeeded in 2ms:\nsource inspected\n"
            )
            huntctl.validate_daybreak_runtime_log(log_path)

            log_path.write_text("model returned prose without opening source\n")
            with self.assertRaisesRegex(SystemExit, "no successful local source-read command"):
                huntctl.validate_daybreak_runtime_log(log_path)

    def test_daybreak_command_explicitly_selects_read_only_sandbox(self) -> None:
        calls = []

        def fake_run_checked(command, **kwargs):
            calls.append(command)
            output_path = Path(command[command.index("--output-last-message") + 1])
            output_path.write_text("# Daybreak attack-plan review\nsource checked\n")
            kwargs["stdout"].write("exec\ncommand in /workspace\n succeeded in 1ms:\nsource\n")
            kwargs["stdout"].flush()

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repo = root / "repo"
            repo.mkdir()
            with (
                mock.patch.object(huntctl, "DAYBREAK_HOME", root / "daybreak-home"),
                mock.patch.object(huntctl, "run_checked", side_effect=fake_run_checked),
            ):
                huntctl.run_daybreak(
                    "review source",
                    cwd=repo,
                    output_path=root / "result.md",
                    log_path=root / "daybreak.log",
                )

        sandbox_index = calls[0].index("--sandbox")
        self.assertEqual(calls[0][sandbox_index + 1], "read-only")


if __name__ == "__main__":
    unittest.main()

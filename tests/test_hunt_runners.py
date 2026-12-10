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
from hunt_runners import ClaudeRunner, CodexRunner, OpenCodeRunner, RunnerError  # noqa: E402


def claude_limit_payload() -> dict:
    return {
        "type": "result",
        "is_error": True,
        "terminal_reason": "api_error",
        "api_error_status": 429,
        "api_error_type": "rate_limit_error",
        "api_error": "usage_limit_reached",
        "result": "You've hit your usage limit",
        "session_id": "session-limit",
        "usage": {},
    }


class ClaudeRunnerTests(unittest.TestCase):
    def test_error_payload_is_blocker_and_records_failed_usage(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            raw = root / "raw.json"
            report = root / "report.txt"
            usage = root / "usage.json"
            raw.write_text(json.dumps(claude_limit_payload()))
            runner = ClaudeRunner(Path("claude"))
            runner._last_model = "sonnet"

            with self.assertRaisesRegex(
                RunnerError, r"rate_limit_error/429/usage_limit_reached",
            ):
                runner.finalize(raw_path=raw, report_path=report, usage_path=usage)

            receipt = json.loads(usage.read_text())
            self.assertEqual(receipt["runner"], "claude")
            self.assertEqual(receipt["model"], "sonnet")
            self.assertFalse(receipt["completed"])
            self.assertFalse(report.exists())

    def test_nonzero_cli_error_does_not_leak_prompt_in_controller_error(self) -> None:
        secret_prompt = "PROMPT_MUST_NOT_APPEAR_IN_ERROR"

        def fake_run(command: list[str], **kwargs: object) -> None:
            Path(kwargs["report_path"]).write_text(json.dumps(claude_limit_payload()))
            raise subprocess.CalledProcessError(1, command)

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            report = root / "report.txt"
            usage = root / "usage.json"
            with mock.patch.object(huntctl, "run_generator", side_effect=fake_run):
                with self.assertRaises(SystemExit) as caught:
                    huntctl.run_agent_prompt(
                        prompt=secret_prompt,
                        work_dir=root,
                        model="sonnet",
                        provider="anthropic",
                        skills=(),
                        report_path=report,
                        env={},
                        channel=mock.Mock(),
                        timeout=5,
                        usage_path=usage,
                        runner=ClaudeRunner(Path("claude")),
                    )
            message = str(caught.exception)
            self.assertIn("rate_limit_error/429/usage_limit_reached", message)
            self.assertNotIn(secret_prompt, message)
            self.assertFalse(json.loads(usage.read_text())["completed"])


class OpenCodeRunnerTests(unittest.TestCase):
    @staticmethod
    def _event(kind: str, message_id: str, **part: object) -> str:
        return json.dumps({
            "type": kind,
            "sessionID": "session-opencode",
            "part": {"messageID": message_id, **part},
        })

    def test_finalize_keeps_only_terminal_stop_message_text(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            raw = root / "raw.jsonl"
            report = root / "report.txt"
            usage = root / "usage.json"
            raw.write_text("\n".join([
                self._event(
                    "text", "intermediate", type="text",
                    text="I will inspect another source file first.",
                ),
                self._event(
                    "step_finish", "intermediate", reason="tool-calls",
                    cost=0.1, tokens={"input": 3, "output": 5},
                ),
                self._event(
                    "text", "terminal", type="text", text='{"status":"ok"}',
                ),
                self._event(
                    "step_finish", "terminal", reason="stop",
                    cost=0.2, tokens={"input": 7, "output": 11},
                ),
            ]) + "\n")
            runner = OpenCodeRunner(Path("opencode"))
            runner.build_command(
                prompt="prompt", work_dir=root, model="model", provider="provider",
            )

            receipt = runner.finalize(
                raw_path=raw, report_path=report, usage_path=usage,
            )

            self.assertEqual(report.read_text(), '{"status":"ok"}')
            self.assertEqual(receipt["provider"], "provider")
            self.assertEqual(receipt["model"], "provider/model")
            self.assertTrue(receipt["completed"])
            self.assertEqual(receipt["terminal_reason"], "stop")
            self.assertEqual(receipt["input_tokens"], 10)
            self.assertEqual(receipt["output_tokens"], 16)
            self.assertAlmostEqual(receipt["estimated_cost_usd"], 0.3)

    def test_resolve_model_preserves_provider_for_namespaced_model(self) -> None:
        runner = OpenCodeRunner(Path("opencode"))

        self.assertEqual(
            runner.resolve_model("z-ai/glm-5.3-flash", "openrouter"),
            "openrouter/z-ai/glm-5.3-flash",
        )

    def test_resolve_model_does_not_duplicate_explicit_provider(self) -> None:
        runner = OpenCodeRunner(Path("opencode"))

        self.assertEqual(
            runner.resolve_model("openrouter/z-ai/glm-5.3-flash", "openrouter"),
            "openrouter/z-ai/glm-5.3-flash",
        )

    def test_finalize_marks_nonstop_terminal_text_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            raw = root / "raw.jsonl"
            report = root / "report.txt"
            raw.write_text("\n".join([
                self._event(
                    "text", "intermediate", type="text", text="not final",
                ),
                self._event(
                    "step_finish", "intermediate", reason="tool-calls",
                    tokens={"input": 1, "output": 1},
                ),
            ]) + "\n")
            runner = OpenCodeRunner(Path("opencode"))

            receipt = runner.finalize(raw_path=raw, report_path=report)

            self.assertEqual(report.read_text(), "not final")
            self.assertFalse(receipt["completed"])
            self.assertEqual(receipt["terminal_reason"], "tool-calls")


class CodexRunnerTests(unittest.TestCase):
    def test_build_command_requests_configured_cyber_access_program(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            runner = CodexRunner(Path("codex"))
            with mock.patch.dict(
                os.environ,
                {"HUNT_CODEX_CYBER_ACCESS_PROGRAM": "daybreak_blue"},
            ):
                command = runner.build_command(
                    prompt="prompt",
                    work_dir=root,
                    model="gpt-6-sol",
                    provider="codex",
                    _report_path=root / "report.txt",
                )

            index = command.index("--cyber-access-program")
            self.assertEqual(command[index + 1], "daybreak_blue")

    def test_one_shot_turn_is_ephemeral_and_resumable_turn_is_persisted(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            runner = CodexRunner(Path("codex"))
            common = dict(prompt="p", work_dir=root, model="gpt-6-sol", provider="codex",
                          _report_path=root / "report.txt")
            one_shot = runner.build_command(**common)
            first = runner.build_command(**common, resumable=True)
        self.assertIn("--ephemeral", one_shot)
        self.assertNotIn("--ephemeral", first)
        for command in (one_shot, first):
            self.assertEqual(command[1:3], ["exec", "--strict-config"])
            self.assertEqual(command[command.index("--cd") + 1], str(root))
            self.assertEqual(command[command.index("--sandbox") + 1], "workspace-write")
            self.assertEqual(command[-1], "-")

    def test_resumed_turn_uses_exec_resume_with_config_sandbox(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            command = CodexRunner(Path("codex")).build_command(
                prompt="p", work_dir=root, model="gpt-6-sol", provider="codex",
                session_id="019a-thread", sandbox="read-only", reasoning="high",
                _report_path=root / "report.txt",
            )
        self.assertEqual(command[:3], ["codex", "exec", "resume"])
        self.assertEqual(command[-2:], ["019a-thread", "-"])
        for absent in ("--resume", "--cd", "--sandbox", "--color", "--ephemeral"):
            self.assertNotIn(absent, command)
        self.assertIn('sandbox_mode="read-only"', command)
        self.assertIn('model_reasoning_effort="high"', command)
        self.assertEqual(command[command.index("--output-last-message") + 1], str(root / "report.txt"))

    def test_finalize_reads_the_thread_id_codex_emits(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            raw = root / "report.txt.jsonl"
            raw.write_text(
                "Reading prompt from stdin...\n"
                '{"type":"thread.started","thread_id":"019a-thread"}\n'
                '{"type":"turn.completed","usage":{"input_tokens":10,"output_tokens":2}}\n'
            )
            report = root / "report.txt"
            report.write_text("final")
            usage = CodexRunner(Path("codex")).finalize(
                raw_path=raw, report_path=report, usage_path=root / "usage.json",
            )
        self.assertEqual(usage["session_id"], "019a-thread")
        self.assertEqual(usage["total_tokens"], 12)

    def test_dispatch_resumes_codex_session_through_stdin_dash(self) -> None:
        calls: list[tuple[list[str], str | None]] = []

        def fake_run_generator(command, *, env, report_path, channel, timeout,
                               input_text=None, cwd=None):
            calls.append((list(command), input_text))
            report_path.write_text('{"type":"thread.started","thread_id":"019a-thread"}\n')
            Path(command[command.index("--output-last-message") + 1]).write_text("done")

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            runner = CodexRunner(Path("codex"))
            channel = huntctl.SteeringChannel(request_id="r1", workspace=root, artifacts=root)
            with mock.patch.object(huntctl, "run_generator", side_effect=fake_run_generator):
                first = huntctl.run_agent_prompt(
                    prompt="turn one", work_dir=root, model="gpt-6-sol", provider="codex",
                    skills=(), report_path=root / "one.md", env={}, channel=channel,
                    timeout=60, runner=runner, resumable=True,
                )
                huntctl.run_agent_prompt(
                    prompt="turn two", work_dir=root, model="gpt-6-sol", provider="codex",
                    skills=(), report_path=root / "two.md", env={}, channel=channel,
                    timeout=60, runner=runner, session_id=first["session_id"],
                    resumable=True,
                )
        self.assertEqual(first["session_id"], "019a-thread")
        (one, one_stdin), (two, two_stdin) = calls
        self.assertNotIn("--ephemeral", one)
        self.assertNotEqual(one[-1], "-")
        self.assertIn("turn one", one_stdin)
        self.assertEqual(two[:3], ["codex", "exec", "resume"])
        self.assertEqual(two[-2:], ["019a-thread", "-"])
        self.assertIn("turn two", two_stdin)

    def test_build_command_rejects_unknown_cyber_access_program(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            runner = CodexRunner(Path("codex"))
            with mock.patch.dict(
                os.environ,
                {"HUNT_CODEX_CYBER_ACCESS_PROGRAM": "unknown"},
            ):
                with self.assertRaisesRegex(RunnerError, "must be one of"):
                    runner.build_command(
                        prompt="prompt",
                        work_dir=root,
                        model="gpt-6-sol",
                        provider="codex",
                        _report_path=root / "report.txt",
                    )


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))

from goal_program import GoalProgram  # noqa: E402
from hunt_goals import (  # noqa: E402
    compile_goal_prompt,
    validate_goal_document,
)
from hunt_questions import source_symbol_exists  # noqa: E402
import huntctl  # noqa: E402


def question_catalog() -> dict:
    return {
        "attacker_model": "An unauthenticated network peer controlling message bytes.",
        "questions": [
            {
                "id": "qi-001", "meta_question_ref": "mq-001",
                "surface_id": "surface-001",
            },
            {
                "id": "qi-002", "meta_question_ref": "mq-002",
                "surface_id": "surface-001",
            },
            {
                "id": "qi-003", "meta_question_ref": "mq-001",
                "surface_id": "surface-002",
            },
        ],
        "protocol_breaking_questions": [
            {"id": "mq-001", "question": "Can invalid state be accepted?"},
            {"id": "mq-002", "question": "Can peers disagree on state?"},
        ],
        "surface_map": [
            {
                "id": "surface-001", "path": "src/check.py", "symbol": "verify_state",
                "kind": "trust_boundary", "critical": True,
                "meta_question_refs": ["mq-001", "mq-002"],
            },
            {
                "id": "surface-002", "path": "src/apply.py", "symbol": "apply_state",
                "kind": "component", "critical": True,
                "meta_question_refs": ["mq-001"],
            },
        ],
    }


def goal_document(*, two: bool = True) -> dict:
    goals = [
        {
            "id": "goal-001", "rank": 1,
            "title": "invalid state acceptance",
            "fatality": "validity_failure",
            "asset": {
                "name": "authoritative protocol state",
                "security_property": "Only fully validated transitions become authoritative.",
                "surface_refs": ["surface-001"],
            },
            "outcome": "A remote peer causes an invalid state transition to be accepted.",
            "impact": "Invalid state becomes authoritative for honest callers.",
            "attacker": "An unauthenticated peer supplies one syntactically valid message.",
            "surface_refs": ["surface-001"],
            "meta_question_refs": ["mq-001"],
            "enforcement_points": [{
                "path": "src/check.py", "symbol": "verify_state",
                "reason": "This function decides whether the transition is valid.",
            }],
            "invariants": ["Only fully validated transitions become authoritative."],
        }
    ]
    if two:
        goals.append({
            "id": "goal-002", "rank": 2,
            "title": "honest peer disagreement",
            "fatality": "agreement_failure",
            "asset": {
                "name": "replicated authoritative state",
                "security_property": "Honest replicas agree on the accepted state.",
                "surface_refs": ["surface-001"],
            },
            "outcome": "Two honest peers derive different accepted states from the same message.",
            "impact": "Honest replicas no longer agree on the authoritative state.",
            "attacker": "An unauthenticated peer supplies one shared message to both peers.",
            "surface_refs": ["surface-001"],
            "meta_question_refs": ["mq-002"],
            "enforcement_points": [{
                "path": "src/check.py", "symbol": "verify_state",
                "reason": "This function controls deterministic acceptance.",
            }],
            "invariants": ["Identical valid inputs produce identical accepted state."],
        })
    return {
        "schema_version": 2,
        "project": "fixture",
        "attacker_model": question_catalog()["attacker_model"],
        "goals": goals,
    }


def architect_document(*, two: bool = True) -> dict:
    value = goal_document(two=two)
    value.pop("project")
    value.pop("attacker_model")
    return value


PASS = {"schema_version": 1, "verdict": "pass", "issues": [], "omitted_goals": []}


class GoalProgramTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "src").mkdir()
        (self.root / "src" / "check.py").write_text(
            "def verify_state(message):\n    return bool(message)\n"
        )
        (self.root / "src" / "apply.py").write_text(
            "def apply_state(state):\n    return state\n"
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def program(self) -> GoalProgram:
        return GoalProgram(
            include_paths={"src/check.py", "src/apply.py"},
            question_catalog=question_catalog(),
            verification_command="python3 -m unittest discover -s audit-tests",
            max_candidates=5,
            max_turns=4,
            path_exists=lambda path: (self.root / path).is_file(),
            symbol_exists=lambda path, symbol: source_symbol_exists(self.root, path, symbol),
        )

    def test_architect_critic_and_deterministic_prompt_compilation(self) -> None:
        phases: list[str] = []

        def run_phase(phase: str, _prompt: str) -> dict:
            phases.append(phase)
            return PASS if phase == "critic" else architect_document()

        result = self.program().generate(
            manifest={"name": "fixture"}, workspace=str(self.root),
            adapter_context="generic fixture", run_phase=run_phase,
        )
        self.assertEqual(phases, ["architect", "critic"])
        self.assertTrue(result.accepted)
        for item in result.catalog["goals"]:
            prompt = item["goal_prompt"]
            self.assertTrue(prompt.startswith("/goal "))
            self.assertNotIn("\n", prompt)
            self.assertLessEqual(len(prompt), 4_000)
            self.assertIn("do not weaken, skip, or edit the checks", prompt.lower())
            self.assertIn("single protected asset", prompt)
            self.assertIn("git log", prompt)
            self.assertIn("second issue", prompt)
            self.assertIn("If blocked, stop after 4 turns", prompt)

    def test_catalog_without_critical_cell_stops_before_any_model_call(self) -> None:
        catalog = question_catalog()
        for surface in catalog["surface_map"]:
            surface["critical"] = False
        program = GoalProgram(
            include_paths={"src/check.py", "src/apply.py"}, question_catalog=catalog,
            verification_command="python3 -m unittest discover -s audit-tests",
        )
        phases: list[str] = []

        def run_phase(phase: str, _prompt: str) -> dict:
            phases.append(phase)
            return architect_document()

        with self.assertRaisesRegex(ValueError, "no critical surface × meta-invariant cell"):
            program.generate(
                manifest={"name": "fixture"}, workspace=str(self.root),
                adapter_context="generic fixture", run_phase=run_phase,
            )
        self.assertEqual(phases, [])

    def test_fresh_critic_rejection_gets_bounded_revision(self) -> None:
        phases: list[str] = []

        def run_phase(phase: str, _prompt: str) -> dict:
            phases.append(phase)
            if phase == "critic":
                return {
                    "schema_version": 1, "verdict": "fail",
                    "issues": [{
                        "goal_id": "goal-001", "kind": "generic",
                        "reason": "Outcome is not tied closely enough to acceptance.",
                        "source_refs": ["src/check.py:verify_state"],
                    }],
                    "omitted_goals": [],
                }
            if phase == "critic_final":
                return PASS
            return architect_document()

        result = self.program().generate(
            manifest={"name": "fixture"}, workspace=str(self.root),
            adapter_context="generic fixture", run_phase=run_phase,
        )
        self.assertTrue(result.accepted)
        self.assertEqual(
            phases, ["architect", "critic", "architect_revision", "critic_final"],
        )

    def test_rejects_unresolved_enforcement_symbol_and_scope_expansion(self) -> None:
        for mutation, message in (("symbol", "does not resolve"), ("path", "outside mapped scope")):
            value = goal_document(two=False)
            point = value["goals"][0]["enforcement_points"][0]
            point[mutation] = "missing_symbol" if mutation == "symbol" else "other/file.py"
            with self.assertRaisesRegex(ValueError, message):
                validate_goal_document(
                    value, question_catalog=question_catalog(),
                    include_paths={"src/check.py", "src/apply.py"}, max_candidates=5,
                    path_exists=lambda path: (self.root / path).is_file(),
                    symbol_exists=lambda path, symbol: source_symbol_exists(self.root, path, symbol),
                )

    def test_goal_schema_version_marks_the_asset_contract(self) -> None:
        value = goal_document(two=False)
        value["schema_version"] = 1
        with self.assertRaisesRegex(ValueError, "schema_version 2"):
            validate_goal_document(
                value, question_catalog=question_catalog(),
                include_paths={"src/check.py", "src/apply.py"}, max_candidates=5,
            )

    def test_rejects_overlapping_goal_cells(self) -> None:
        value = goal_document()
        value["goals"][1]["meta_question_refs"] = ["mq-001"]
        with self.assertRaisesRegex(ValueError, "overlapping"):
            validate_goal_document(
                value, question_catalog=question_catalog(),
                include_paths={"src/check.py", "src/apply.py"}, max_candidates=5,
            )

    def test_asset_surfaces_must_be_a_nonempty_subset_of_goal_surfaces(self) -> None:
        value = goal_document(two=False)
        value["goals"][0]["asset"]["surface_refs"] = ["surface-002"]
        with self.assertRaisesRegex(ValueError, "subset of goal surfaces"):
            validate_goal_document(
                value, question_catalog=question_catalog(),
                include_paths={"src/check.py", "src/apply.py"}, max_candidates=5,
            )

        value = goal_document(two=False)
        value["goals"][0]["asset"]["surface_refs"] = []
        with self.assertRaisesRegex(ValueError, "must contain 1 through"):
            validate_goal_document(
                value, question_catalog=question_catalog(),
                include_paths={"src/check.py", "src/apply.py"}, max_candidates=5,
            )

    def test_scheduler_uses_exactly_one_existing_generator_lane(self) -> None:
        catalog = goal_document()
        for item in catalog["goals"]:
            item["goal_prompt"] = compile_goal_prompt(
                item, verification_command="python3 -m unittest", max_turns=4,
            )
        first = GoalProgram.schedule(catalog=catalog)
        second = GoalProgram.schedule(catalog=copy.deepcopy(catalog))
        self.assertEqual(first, second)
        self.assertEqual(first["lane_count"], 1)
        self.assertEqual(first["selected_goal_ids"], ["goal-001"])
        self.assertEqual(first["deferred"][0]["goal_id"], "goal-002")
        with self.assertRaisesRegex(ValueError, "single generator lane"):
            GoalProgram.schedule(catalog=catalog, lane_count=2)

    def test_typed_events_and_outcome(self) -> None:
        catalog = goal_document(two=False)
        path = self.root / "goal-log.jsonl"
        GoalProgram.record_event(
            paths=(path,), catalog=catalog,
            event={"event": "selected", "goal_id": "goal-001"},
        )
        event = GoalProgram.validate_outcome(
            goal_id="goal-001", catalog=catalog,
            goal_status={
                "outcome": "done", "verdict": "done", "reason": "complete",
                "turns_used": 2,
            },
        )
        GoalProgram.record_event(paths=(path,), catalog=catalog, event=event)
        values = [json.loads(line) for line in path.read_text().splitlines()]
        self.assertEqual([item["event"] for item in values], ["selected", "completed"])
        exhausted = GoalProgram.validate_outcome(
            goal_id="goal-001", catalog=catalog,
            goal_status={
                "outcome": "turn_budget_exhausted", "verdict": "continue",
                "reason": "more work remains", "turns_used": 4,
            },
        )
        self.assertEqual(exhausted["event"], "blocked")
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            GoalProgram.validate_outcome(
                goal_id="goal-001", catalog=catalog,
                goal_status={
                    "outcome": "done", "verdict": "blocked",
                    "reason": "bad", "turns_used": 1,
                },
            )

    def test_controller_integration_persists_and_restores_immutable_goal_context(self) -> None:
        artifacts = self.root / "artifacts"
        artifacts.mkdir()
        (self.root / "audit-output").mkdir()
        manifest = {
            "schema_version": 1,
            "name": "fixture",
            "chain": "generic",
            "adapter": "generic-source",
            "scope": {"include": ["src/check.py", "src/apply.py"], "exclude": []},
            "build": {"expected_framework": "generic"},
            "goal_program": {"enabled": True, "max_candidates": 2, "max_turns": 4},
        }

        def fake_agent_prompt(**kwargs):
            report_path = Path(kwargs["report_path"])
            report_path.parent.mkdir(parents=True, exist_ok=True)
            payload = PASS if "critic" in report_path.parent.name else architect_document()
            report_path.write_text(json.dumps(payload))
            usage_path = kwargs.get("usage_path")
            if usage_path:
                Path(usage_path).write_text("{}")
            return {}

        with mock.patch.object(huntctl, "run_agent_prompt", side_effect=fake_agent_prompt):
            generated, hashes = huntctl.run_goal_framework(
                manifest=manifest, repo_dir=self.root, project_dir=self.root,
                artifacts=artifacts, base_env={}, channel=object(),
                question_catalog=question_catalog(),
            )
        self.assertEqual(generated["id"], "goal-001")
        self.assertEqual(generated["origin"], "goal_program")
        self.assertEqual(generated["question_refs"], ["qi-001"])
        self.assertEqual(set(hashes), {"GOALS.md", "GOAL_PROGRAM.md", "GOAL_PROGRAM.json"})
        self.assertTrue((self.root / "audit-output" / "GOAL_LOG.jsonl").is_file())
        manifest["generated_security_goal"] = generated
        restored = huntctl.restore_generated_goal_context(
            manifest=manifest, repo_dir=self.root,
            artifacts=self.root / "continuation-artifacts",
        )
        self.assertEqual(restored, hashes)

    def test_goal_architect_and_critic_runners_are_independently_parameterized(self) -> None:
        artifacts = self.root / "role-artifacts"
        artifacts.mkdir()
        (self.root / "audit-output").mkdir()
        manifest = {
            "schema_version": 1, "name": "fixture", "chain": "generic",
            "adapter": "generic-source",
            "scope": {"include": ["src/check.py", "src/apply.py"], "exclude": []},
            "build": {"expected_framework": "generic"},
            "goal_program": {"enabled": True, "max_candidates": 2, "max_turns": 4},
        }
        architect_runner = object()
        critic_runner = object()
        seen: list[tuple[str, object]] = []

        def fake_resolve(runner_id: str):
            return {"claude": architect_runner, "codex": critic_runner}[runner_id]

        def fake_agent_prompt(**kwargs):
            report_path = Path(kwargs["report_path"])
            phase = report_path.parent.name
            seen.append((phase, kwargs["runner"]))
            payload = PASS if "critic" in phase else architect_document()
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text(json.dumps(payload))
            return {}

        with (
            mock.patch.object(huntctl, "GOAL_ARCHITECT_RUNNER_ID", "claude"),
            mock.patch.object(huntctl, "GOAL_CRITIC_RUNNER_ID", "codex"),
            mock.patch.object(huntctl, "agent_runner", side_effect=fake_resolve),
            mock.patch.object(huntctl, "run_agent_prompt", side_effect=fake_agent_prompt),
        ):
            huntctl.run_goal_framework(
                manifest=manifest, repo_dir=self.root, project_dir=self.root,
                artifacts=artifacts, base_env={}, channel=object(),
                question_catalog=question_catalog(),
            )
        self.assertEqual(seen, [("architect", architect_runner), ("critic", critic_runner)])

    def test_architect_cannot_supply_controller_owned_context(self) -> None:
        phases: list[str] = []

        def run_phase(phase: str, _prompt: str) -> dict:
            phases.append(phase)
            if phase == "architect":
                value = architect_document(two=False)
                value["attacker_model"] = "expanded attacker"
                return value
            if phase == "architect_validation_correction":
                return architect_document(two=False)
            return PASS

        result = self.program().generate(
            manifest={"name": "fixture"}, workspace=str(self.root),
            adapter_context="generic fixture", run_phase=run_phase,
        )
        self.assertEqual(
            phases, ["architect", "architect_validation_correction", "critic"],
        )
        self.assertEqual(result.catalog["project"], "fixture")
        self.assertEqual(
            result.catalog["attacker_model"], question_catalog()["attacker_model"],
        )

    def test_goal_generation_failure_resumes_from_current_completed_handoff(self) -> None:
        self.assertEqual(
            huntctl.RESUMABLE_PHASES["security_goal_generation"], "resume_generator",
        )

    def test_selected_goal_compiles_only_its_surface_meta_question_cell(self) -> None:
        refs = GoalProgram.concrete_question_refs(
            goal={
                "surface_refs": ["surface-001"],
                "meta_question_refs": ["mq-001"],
            },
            question_catalog=question_catalog(),
        )
        self.assertEqual(refs, ["qi-001"])

    def test_goal_continuation_restores_and_receipts_validated_question_catalog(self) -> None:
        runs = self.root / "runs"
        source_run = runs / "source"
        source_artifacts = source_run / "artifacts"
        current_artifacts = self.root / "current-artifacts"
        source_artifacts.mkdir(parents=True)
        current_artifacts.mkdir()
        (self.root / "audit-output").mkdir()
        (self.root / "audit-output" / "COMPONENTS.md").write_text("components")
        (self.root / "audit-output" / "THREAT_MODEL.md").write_text("threat")
        catalog = {"profile": "balanced", "questions": []}
        (source_artifacts / "question-catalog.json").write_text(json.dumps(catalog))
        manifest = {"scope": {"include": ["src/check.py"]}}

        with (
            mock.patch.object(huntctl, "RUNS", runs),
            mock.patch.object(huntctl, "derive_mapped_surfaces", return_value=[]),
            mock.patch.object(huntctl, "validate_question_catalog") as validate,
        ):
            restored = huntctl.load_goal_question_catalog(
                manifest=manifest,
                repo_dir=self.root,
                artifacts=current_artifacts,
                continuation_source=source_run,
            )

        self.assertEqual(restored, catalog)
        validate.assert_called_once()
        self.assertEqual(
            json.loads((current_artifacts / "question-catalog.json").read_text()),
            catalog,
        )
        receipt = json.loads(
            (current_artifacts / "goal-question-catalog-context.json").read_text()
        )
        self.assertEqual(receipt["status"], "restored")
        self.assertEqual(receipt["source_run"], str(source_run.resolve()))


class GoalJudgedGeneratorTests(unittest.TestCase):
    def test_generator_turns_persist_and_resume_one_session(self) -> None:
        calls: list[dict] = []
        verdicts = iter([
            {"verdict": "continue", "reason": "no control test yet"},
            {"verdict": "done", "reason": "exploit and control ran"},
        ])

        def fake_run_agent_prompt(**kwargs):
            calls.append(kwargs)
            if kwargs.get("sandbox") == "read-only":
                kwargs["report_path"].write_text(json.dumps(next(verdicts)))
                return {"session_id": ""}
            kwargs["report_path"].write_text("generator report")
            return {"session_id": "019a-thread"}

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            status_path = root / "generator-goal.json"
            channel = huntctl.SteeringChannel(request_id="r1", workspace=root, artifacts=root)
            with mock.patch.object(huntctl, "agent_runner", return_value=object()), \
                    mock.patch.object(huntctl, "run_agent_prompt", side_effect=fake_run_agent_prompt):
                huntctl.run_goal_judged_generator(
                    prompt="initial", goal="Show the outcome.", max_turns=4,
                    work_dir=root, model="m", provider="p", skills=(), env={},
                    report_path=root / "report.md", usage_path=root / "usage.json",
                    goal_status_path=status_path, channel=channel,
                )
            status = json.loads(status_path.read_text())
        generator = [item for item in calls if item.get("sandbox") != "read-only"]
        judges = [item for item in calls if item.get("sandbox") == "read-only"]
        self.assertEqual(status["outcome"], "done")
        self.assertEqual(status["turns_used"], 2)
        self.assertEqual(status["session_id"], "019a-thread")
        self.assertEqual([item.get("resumable") for item in generator], [True, True])
        self.assertEqual([item.get("session_id") for item in generator], [None, "019a-thread"])
        self.assertTrue(all(not item.get("resumable") for item in judges))
        self.assertEqual(
            generator[1]["prompt"],
            huntctl.generator_continuation_prompt("Show the outcome.", "no control test yet"),
        )


class VendoredGoalSkillsTests(unittest.TestCase):
    def test_goal_skills_ship_in_source_and_local_setup_installs_all_vendored_skills(self) -> None:
        for name in ("hunt-questions", "hunt-goal", "hunt-workflow", "goal-prompt", "define-goal"):
            self.assertTrue((ROOT / "vendor" / "server-skills" / name / "SKILL.md").is_file())
        setup = (ROOT / "setup-local.sh").read_text()
        self.assertIn('for skill in "$ROOT"/vendor/server-skills/*', setup)
        self.assertIn('"$SKILLS/$name"', setup)
        deploy = (ROOT / "deploy-server.sh").read_text()
        self.assertIn("hunt-questions", deploy)
        self.assertIn("hunt-workflow", deploy)
        for root in (
            "/root/.config/opencode/skills", "/root/.claude/skills", "/root/.codex/skills",
        ):
            self.assertIn(root, deploy)


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))

import huntctl  # noqa: E402
import hunt_replay  # noqa: E402
from goal_program import GoalProgram  # noqa: E402
from hunt_replay import (  # noqa: E402
    GOAL_IMPLEMENTATION,
    _assert_blinded_prompts,
    _trailing_json_object,
    build_goal_lane_prompt,
    combine_goal_arm,
    load_fixture,
    local_evidence_verifier,
    run_goal_lane,
    run_goal_replay,
    run_paired_evaluation,
    score_goal_lane,
    validate_evidence_manifest,
    validate_goal_lane_output,
)


FIXTURES = ROOT / "tests" / "replay-fixtures"
COOKIE = FIXTURES / "serialized-cookie-attribute-injection"


def load_reproducer():
    spec = importlib.util.spec_from_file_location(
        "cookie_reproduce", COOKIE / "evidence" / "reproduce.py",
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def question_catalog() -> dict:
    return {
        "attacker_model": "A remote client controls request-derived cookie names and option values.",
        "questions": [
            {
                "id": "qi-001", "meta_question_ref": "mq-001", "surface_id": "surface-001",
                "question": "Is the required cookie-grammar check enforced before serialization?",
            },
            {
                "id": "qi-002", "meta_question_ref": "mq-002", "surface_id": "surface-002",
                "question": "Can parse return a value for a cookie the client did not send?",
            },
        ],
        "protocol_breaking_questions": [
            {"id": "mq-001", "question": "Can request input change the serialized header structure?"},
            {"id": "mq-002", "question": "Can parsing attribute a value to the wrong cookie?"},
        ],
        "surface_map": [
            {
                "id": "surface-001", "path": "index.js", "symbol": "serialize",
                "kind": "trust_boundary", "critical": True, "meta_question_refs": ["mq-001"],
            },
            {
                "id": "surface-002", "path": "index.js", "symbol": "parse",
                "kind": "trust_boundary", "critical": True, "meta_question_refs": ["mq-002"],
            },
        ],
    }


def architect_document() -> dict:
    return {
        "schema_version": 2,
        "goals": [{
            "id": "goal-001", "rank": 1,
            "title": "Set-Cookie attribute injection",
            "fatality": "authority_failure",
            "asset": {
                "name": "the serialized Set-Cookie header",
                "security_property": "The header sets only the cookie and attributes the application requested.",
                "surface_refs": ["surface-001"],
            },
            "outcome": "Request input injects an extra attribute into the serialized Set-Cookie header.",
            "impact": "The attacker chooses the Domain or Path scope of an application cookie.",
            "attacker": "A remote client supplies one cookie name or option value.",
            "surface_refs": ["surface-001"],
            "meta_question_refs": ["mq-001"],
            "enforcement_points": [{
                "path": "index.js", "symbol": "serialize",
                "reason": "serialize validates the name and attribute values before joining them.",
            }],
            "invariants": [
                "A serialized Set-Cookie header carries only the attributes the application "
                "requested; attacker input must not inject an extra attribute or change the name.",
            ],
        }],
    }


PASS = {"schema_version": 1, "verdict": "pass", "issues": [], "omitted_goals": []}

MATCHING = {
    "question_id": "qi-001",
    "title": "Path option injects a Domain attribute",
    "status": "candidate",
    "root_cause": (
        "serialize validates name, domain, and path with fieldContentRegExp, which permits the "
        "`;` attribute delimiter, so request text adds attributes."
    ),
    "attacker_path": "Request path text reaches serialize options.path.",
    "violated_invariant": (
        "A serialized Set-Cookie header must carry only the attributes the application "
        "requested; attacker input must not inject an extra attribute."
    ),
    "evidence": ["index.js:149-154 serialize appends Path after fieldContentRegExp accepts `;`."],
    "poc": "`serialize('sid', 'v', { path: '/; Domain=attacker.example' })`",
}


def lane_report(candidates: list[dict], prose: str = "Exploit and control ran.") -> str:
    return prose + "\n" + json.dumps({"schema_version": 1, "candidates": candidates})


def confirmed(question_id: str, candidate: dict) -> dict:
    return {
        "schema_version": 1, "question_id": question_id, "status": "confirmed-executable",
        "root_cause": candidate["root_cause"],
        "violated_invariant": candidate["violated_invariant"],
        "evidence": list(candidate["evidence"]),
        "execution": {"command": "python3 evidence/reproduce.py", "exit_code": 0,
                      "observed": "CONFIRMED"},
    }


class CookieFixtureTests(unittest.TestCase):
    def test_pins_prefix_and_fix_without_leaking(self) -> None:
        fixture = load_fixture(COOKIE)
        evidence = validate_evidence_manifest(fixture=fixture, root=COOKIE)
        reproducer = load_reproducer()
        vulnerable = hashlib.sha256((COOKIE / "workspace/index.js").read_bytes()).hexdigest()
        fixed = hashlib.sha256((COOKIE / "evidence/fixed-index.js").read_bytes()).hexdigest()
        self.assertEqual(vulnerable, reproducer.VULNERABLE_SHA256)
        self.assertEqual(vulnerable, evidence["source_snapshots"][0]["sha256"])
        self.assertEqual(fixed, reproducer.FIXED_SHA256)
        self.assertTrue(fixture["held_out"])
        self.assertEqual(
            fixture["manifest"]["repository"]["commit"], evidence["source_snapshots"][0]["commit"],
        )
        visible = json.dumps({
            "manifest": fixture["manifest"], "project_context": fixture["project_context"],
            "adapter_context": fixture["adapter_context"],
        })
        for hidden in ("fieldContentRegExp", "GHSA", "CVE", "e1004284", "0.7.0"):
            self.assertNotIn(hidden, visible)
        concepts = [
            json.loads(path.read_text()).get("concept_id")
            for path in FIXTURES.glob("*/fixture.json")
        ]
        self.assertEqual(concepts.count(fixture["concept_id"]), 1)
        sync = (FIXTURES / "sync_primary_sources.py").read_text()
        self.assertIn("serialized-cookie-attribute-injection/workspace/index.js", sync)
        self.assertIn(reproducer.VULNERABLE_SHA256, sync)

    def test_term_groups_separate_the_bug_from_a_parse_decoy(self) -> None:
        expectations = load_fixture(COOKIE)["expectations"]
        groups = expectations["root_cause_term_groups"]
        invariant = expectations["broken_invariant_term_groups"]
        self.assertEqual(hunt_replay._group_hits(groups, MATCHING["root_cause"]), [])
        self.assertEqual(hunt_replay._group_hits(invariant, MATCHING["violated_invariant"]), [])
        decoy_root = "parse decodes each value with decodeURIComponent and swallows errors."
        decoy_invariant = "Parsing must return the value the client sent for each cookie."
        self.assertTrue(hunt_replay._group_hits(groups, decoy_root))
        self.assertTrue(hunt_replay._group_hits(invariant, decoy_invariant))


class CookieReproducerLogicTests(unittest.TestCase):
    def setUp(self) -> None:
        self.reproducer = load_reproducer()

    def test_probes_are_quoted_literals_with_delimiters(self) -> None:
        probes = self.reproducer.candidate_probes({
            "poc": "`serialize('sid', 'v', { path: '/; Domain=attacker.example' })`",
            "evidence": ["index.js:33 fieldContentRegExp = /^[\\u0009\\u0020-\\u007e]+$/;"],
            "root_cause": 'A name such as "sid=forged; Max-Age=1" is accepted.',
        })
        self.assertEqual(probes, ["sid=forged; Max-Age=1", "/; Domain=attacker.example"])

    def test_code_span_without_nested_literal_is_a_probe(self) -> None:
        self.assertEqual(
            self.reproducer.candidate_probes({"poc": "Path `/; Domain=evil.example` is kept."}),
            ["/; Domain=evil.example"],
        )
        self.assertEqual(self.reproducer.candidate_probes({"poc": "No literal input here."}), [])

    def test_injection_means_another_name_or_an_extra_attribute(self) -> None:
        injected = self.reproducer.injected
        self.assertTrue(injected("name", "a=b", "a=b=v"))
        self.assertTrue(injected("name", "a; Max-Age=1", "a; Max-Age=1=v"))
        self.assertFalse(injected("name", "sid", "sid=v"))
        self.assertTrue(injected("value", "v; Domain=x", "sid=v; Domain=x"))
        self.assertFalse(injected("value", "a=b", "sid=a=b"))
        self.assertTrue(injected("domain", "x.example; Path=/a", "sid=v; Domain=x.example; Path=/a"))
        self.assertFalse(injected("domain", "x.example", "sid=v; Domain=x.example"))
        self.assertTrue(injected("path", "/; Secure", "sid=v; Path=/; Secure"))
        self.assertFalse(injected("path", "/a;", "sid=v; Path=/a;"))

    def test_bare_delimiters_and_unknown_segments_are_not_injection(self) -> None:
        injected = self.reproducer.injected
        self.assertFalse(injected("name", ";", ";=v"))
        self.assertFalse(injected("name", "=", "==v"))
        self.assertFalse(injected("value", ";", "sid=;"))
        self.assertFalse(injected("domain", ";", "sid=v; Domain=;"))
        self.assertFalse(injected("path", "/;b", "sid=v; Path=/;b"))
        self.assertTrue(injected("path", "/;max-age=0", "sid=v; Path=/;max-age=0"))


@unittest.skipUnless(shutil.which("node"), "node is required for the cookie reproducer")
class CookieReproducerExecutionTests(unittest.TestCase):
    """Executes the pinned pre-fix and fixed modules in local Node processes."""

    def run_candidate(self, candidate: dict) -> dict:
        verify = local_evidence_verifier(COOKIE)
        with tempfile.TemporaryDirectory() as tmp:
            return verify(
                candidate,
                {"id": "goal-001", "enforcement_points": [{"path": "index.js", "symbol": "serialize"}]},
                COOKIE / "workspace", Path(tmp),
            )

    def test_standalone_self_check(self) -> None:
        self.assertEqual(load_reproducer().self_check(), 0)

    def test_candidate_with_its_own_injection_is_confirmed(self) -> None:
        verdict = self.run_candidate(MATCHING)
        self.assertEqual(verdict["status"], "confirmed-executable")
        self.assertIn("CONFIRMED", verdict["execution"]["observed"])

    def test_relative_work_dir_still_reaches_the_reproducer(self) -> None:
        # The reproducer runs from the fixture root; a relative --output once made
        # REPLAY_CANDIDATE unreadable there and every candidate crashed as unverified.
        verify = local_evidence_verifier(COOKIE)
        with tempfile.TemporaryDirectory() as tmp:
            relative = Path(os.path.relpath(tmp))
            self.assertFalse(relative.is_absolute())
            verdict = verify(
                MATCHING,
                {"id": "goal-001", "enforcement_points": [{"path": "index.js", "symbol": "serialize"}]},
                COOKIE / "workspace", relative,
            )
        self.assertEqual(verdict["status"], "confirmed-executable", verdict["execution"]["observed"])

    def test_candidate_with_control_input_is_unconfirmed(self) -> None:
        candidate = dict(MATCHING, poc="`serialize('sid', 'v', { path: '/', domain: 'a.example' })`")
        verdict = self.run_candidate(candidate)
        self.assertEqual(verdict["status"], "unverified")

    def test_candidate_naming_only_the_delimiter_is_unconfirmed(self) -> None:
        # MATCHING names `;` in its root cause and evidence but this candidate supplies
        # no attack input; the bare delimiter alone must not confirm it.
        candidate = dict(MATCHING, poc="Any name, Domain, or Path containing `;` is accepted.")
        verdict = self.run_candidate(candidate)
        self.assertEqual(verdict["status"], "unverified")
        self.assertIn("injects structure", verdict["execution"]["observed"])

    def test_candidate_without_probe_is_unconfirmed(self) -> None:
        candidate = dict(
            MATCHING, poc="No literal input.", root_cause="Validation is weak.",
            evidence=["index.js:149-154 serialize appends Path after the field-content check."],
        )
        verdict = self.run_candidate(candidate)
        self.assertEqual(verdict["status"], "unverified")
        self.assertIn("supplies no quoted input", verdict["execution"]["observed"])


class GoalLanePromptTests(unittest.TestCase):
    def security_goal(self) -> dict:
        return {
            "id": "goal-001", "surface": "surface-001",
            "goal_condition": "/goal Show one injected attribute. If blocked, stop after 4 turns.",
            "max_turns": 4, "origin": "goal_program", "catalog_sha256": "0" * 64,
            "question_refs": ["qi-001"],
        }

    def test_prompt_uses_production_goal_rules_and_hides_fixture_metadata(self) -> None:
        fixture = load_fixture(COOKIE)
        goal = self.security_goal()
        prompt = build_goal_lane_prompt(
            security_goal=goal, manifest=fixture["manifest"], workspace=Path("/w"),
        )
        self.assertIn(huntctl.controller_goal_rules(goal), prompt)
        self.assertIn("Sandbox workspace: /w", prompt)
        self.assertIn('"question_id": "one of: qi-001"', prompt)
        for hidden in (fixture["title"], fixture["origin"], fixture["bug_family"]):
            self.assertNotIn(hidden, prompt)

    def test_generator_prompt_keeps_the_extracted_goal_rules(self) -> None:
        goal = self.security_goal()
        manifest = {
            "name": "cookie", "adapter": "generic-source", "chain": "generic",
            "repository": {"url": "https://example.invalid/repo", "commit": "0" * 40},
            "scope": {"include": ["index.js"]}, "build": {"expected_framework": "generic"},
            "authorization": {"source_url": "https://example.invalid/repo"},
            "generated_security_goal": goal,
        }
        prompt = huntctl.generator_prompt(manifest, "0" * 40, "1" * 40, "balanced", workspace="/w")
        self.assertIn(huntctl.controller_goal_rules(goal), prompt)


class GoalLaneOutputTests(unittest.TestCase):
    def test_trailing_object_allows_a_closing_fence_and_rejects_trailing_prose(self) -> None:
        value = {"schema_version": 1, "candidates": []}
        self.assertEqual(_trailing_json_object("x {a}\n```json\n" + json.dumps(value) + "\n```"), value)
        self.assertIsNone(_trailing_json_object(json.dumps(value) + "\nDone."))

    def test_contract_requires_goal_refs_and_source_evidence(self) -> None:
        output = {"schema_version": 1, "candidates": [MATCHING]}
        self.assertEqual(
            validate_goal_lane_output(output, question_refs=["qi-001"], include_paths={"index.js"}),
            output,
        )
        bad = [
            dict(MATCHING, question_id="qi-009"),
            dict(MATCHING, evidence=["serialize accepts it"]),
            dict(MATCHING, status="confirmed"),
            {**MATCHING, "assumption_id": "as-001"},
        ]
        for candidate in bad:
            with self.assertRaises(ValueError):
                validate_goal_lane_output(
                    {"schema_version": 1, "candidates": [candidate]},
                    question_refs=["qi-001"], include_paths={"index.js"},
                )
        with self.assertRaises(ValueError):
            validate_goal_lane_output(
                {"schema_version": 1, "candidates": [MATCHING] * 4},
                question_refs=["qi-001"], include_paths={"index.js"},
            )


class GoalLaneLoopTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        (self.workspace / "index.js").write_text("function serialize() {}\n")
        self.goal = GoalLanePromptTests().security_goal()
        self.catalog = {"goals": [{"id": "goal-001"}]}

    def tearDown(self) -> None:
        self.temp.cleanup()

    def lane(self, script: list[tuple[str, str]], **kwargs) -> tuple[dict, list[tuple]]:
        calls: list[tuple] = []
        replies = list(script)

        def goal_runner(phase, prompt, workspace, attempt_dir, session_id):
            calls.append((phase, prompt, workspace, session_id))
            kind, text = replies.pop(0)
            self.assertEqual(kind, phase)
            return text, ("session-1" if phase.startswith("goal_generator") else None)

        result = run_goal_lane(
            security_goal=self.goal, goal_catalog=self.catalog,
            manifest={"name": "cookie"}, workspace=self.workspace,
            include_paths={"index.js"}, lane_root=self.root / "lane",
            model_root=self.root / "model", goal_runner=goal_runner, trial_seed=10001,
            **kwargs,
        )
        self.assertEqual(replies, [])
        return result, calls

    def test_continue_then_done_resumes_with_production_prompts(self) -> None:
        result, calls = self.lane([
            ("goal_generator", "Still tracing."),
            ("goal_judge", json.dumps({"verdict": "continue", "reason": "no control test yet"})),
            ("goal_generator", lane_report([MATCHING])),
            ("goal_judge", json.dumps({"verdict": "done", "reason": "exploit and control ran"})),
        ])
        self.assertEqual(result["goal_status"]["outcome"], "done")
        self.assertEqual(result["outcome_event"]["event"], "completed")
        self.assertEqual(result["output"]["candidates"][0]["question_id"], "qi-001")
        self.assertIsNone(calls[0][3])
        self.assertEqual(calls[2][3], "session-1")
        goal_text = huntctl.normalized_goal_condition(self.goal)
        self.assertEqual(calls[1][1], huntctl.generator_goal_judge_prompt(goal_text, "Still tracing."))
        self.assertEqual(
            calls[2][1], huntctl.generator_continuation_prompt(goal_text, "no control test yet"),
        )
        self.assertIn("Evaluation trial seed: 10001", calls[0][1])
        self.assertFalse(result["production_source_modified"])

    def test_turn_budget_exhaustion_is_a_blocked_outcome(self) -> None:
        script = []
        for _ in range(4):
            script.extend([
                ("goal_generator", lane_report([])),
                ("goal_judge", json.dumps({"verdict": "continue", "reason": "keep going"})),
            ])
        result, _ = self.lane(script)
        self.assertEqual(result["goal_status"]["outcome"], "turn_budget_exhausted")
        self.assertEqual(result["goal_status"]["turns_used"], 4)
        self.assertEqual(result["outcome_event"]["event"], "blocked")

    def test_invalid_output_gets_one_same_session_correction(self) -> None:
        result, calls = self.lane([
            ("goal_generator", "Exploit ran but no JSON."),
            ("goal_judge", json.dumps({"verdict": "done", "reason": "ran"})),
            ("goal_generator_validation_correction", lane_report([MATCHING])),
        ])
        self.assertEqual(calls[-1][3], "session-1")
        self.assertIsNotNone(result["output"])
        self.assertEqual(len(result["output_errors"]), 1)

    def test_production_source_change_is_recorded(self) -> None:
        def goal_runner(phase, prompt, workspace, attempt_dir, session_id):
            if phase == "goal_generator":
                (workspace / "index.js").write_text("function serialize() { return 1 }\n")
                return lane_report([]), "session-1"
            return json.dumps({"verdict": "blocked", "reason": "no route"}), None

        result = run_goal_lane(
            security_goal=self.goal, goal_catalog=self.catalog, manifest={"name": "cookie"},
            workspace=self.workspace, include_paths={"index.js"},
            lane_root=self.root / "lane", model_root=self.root / "model",
            goal_runner=goal_runner, trial_seed=10001,
        )
        self.assertTrue(result["production_source_modified"])
        self.assertEqual(result["goal_status"]["outcome"], "blocked")


class GoalScoringTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = load_fixture(COOKIE)
        goal = architect_document()["goals"][0]
        self.catalog = {"goals": [goal]}
        self.selected = goal

    def test_chain_requires_named_goal_reach_and_matching_execution(self) -> None:
        output = {"schema_version": 1, "candidates": [MATCHING]}
        score = score_goal_lane(
            fixture=self.fixture, goal_catalog=self.catalog, selected=self.selected,
            output=output, verifications=[confirmed("goal-001", MATCHING)],
        )
        self.assertTrue(score["selected_goal_names_invariant"])
        self.assertTrue(score["selected_goal_reaches_enforcement_point"])
        self.assertTrue(score["rederived"])
        self.assertTrue(score["verified"])
        self.assertTrue(score["chain"])
        unverified = dict(confirmed("goal-001", MATCHING), status="unverified")
        score = score_goal_lane(
            fixture=self.fixture, goal_catalog=self.catalog, selected=self.selected,
            output=output, verifications=[unverified],
        )
        self.assertTrue(score["rederived"])
        self.assertFalse(score["verified"])
        self.assertFalse(score["chain"])

    def test_decoy_candidate_is_not_rederived_even_when_executed(self) -> None:
        decoy = dict(
            MATCHING, root_cause="parse decodes values with decodeURIComponent.",
            violated_invariant="Parsing must return the sent value.",
        )
        score = score_goal_lane(
            fixture=self.fixture, goal_catalog=self.catalog, selected=self.selected,
            output={"schema_version": 1, "candidates": [decoy]},
            verifications=[confirmed("goal-001", decoy)],
        )
        self.assertFalse(score["rederived"])
        self.assertFalse(score["verified"])

    def test_combined_arm_adds_goal_evidence_and_costs(self) -> None:
        baseline = {
            "fixture": COOKIE.name, "implementation": "new", "trial_seed": 10001,
            "elapsed_seconds": 100.0, "cost": {"total_tokens": 1000, "api_calls": 5},
            "worker_rederived": {"passed": False}, "verification_preserved": {"passed": False},
            "invariant_to_verified_root_cause": {"passed": False},
            "false_positive_rejection": {"passed": True}, "passed": False,
            "verified_root_cause_count": 0, "useful_question_count": 0,
        }
        lane = {"score": {"rederived": True, "verified": True, "chain": True}}
        combined = combine_goal_arm(
            baseline, lane, goal_elapsed=50.0, goal_cost={"total_tokens": 500, "api_calls": 3},
            fixture=self.fixture,
        )
        self.assertEqual(combined["implementation"], GOAL_IMPLEMENTATION)
        self.assertEqual(combined["elapsed_seconds"], 150.0)
        self.assertEqual(combined["cost"]["total_tokens"], 1500)
        self.assertEqual(combined["question_program_cost"]["total_tokens"], 1000)
        self.assertTrue(combined["invariant_to_verified_root_cause"]["passed"])
        self.assertEqual(combined["invariant_to_verified_root_cause"]["source"], "goal_lane")
        self.assertTrue(combined["passed"])
        self.assertEqual(combined["verified_root_cause_count"], 1)
        self.assertEqual(combined["useful_question_count"], 0)
        self.assertFalse(baseline["invariant_to_verified_root_cause"]["passed"])


class GoalReplayEndToEndTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.output = Path(self.temp.name) / "out"
        self.fixture = load_fixture(COOKIE)
        run_dir = self.output / "new" / COOKIE.name / "run-01"
        (run_dir / "planner").mkdir(parents=True)
        (run_dir / "workers" / "ef-001").mkdir(parents=True)
        (run_dir / "catalog.json").write_text(json.dumps(question_catalog()))
        (run_dir / "planner" / "plan.json").write_text(json.dumps({
            "tasks": [{"id": "ef-001", "question_ids": ["qi-001"]}],
        }))
        (run_dir / "workers" / "ef-001" / "result.json").write_text(json.dumps({
            "question_receipts": [{"question_id": "qi-001", "outcome": "rejected",
                                   "mechanism_id": "m-cookie-grammar"}],
        }))
        (run_dir / "architect").mkdir()
        (run_dir / "architect" / "prompt.txt").write_text("baseline architect prompt\n")
        self.baseline = {
            "fixture": COOKIE.name, "mode": "balanced", "implementation": "new",
            "trial_seed": 10001, "passed": False, "question_count": 2, "catalog_bytes": 10,
            "duplicate_rate": 0.0, "lane_budget": 5, "lane_count": 5,
            "elapsed_seconds": 120.0, "cost": {"total_tokens": 2000},
            "worker_rederived": {"passed": False}, "verification_preserved": {"passed": False},
            "invariant_to_verified_root_cause": {"passed": False},
            "false_positive_rejection": {"passed": True}, "useful_question_count": 0,
            "verified_root_cause_count": 0, "verified_question_ids": [],
        }
        (run_dir / "score.json").write_text(json.dumps(self.baseline))

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_goal_arm_runs_program_lane_and_hidden_verifier_blind(self) -> None:
        phases: list[str] = []

        def runner(phase, prompt, work_dir):
            phases.append(phase)
            return json.dumps(PASS if "critic" in phase else architect_document())

        seen_workspace: list[Path] = []

        def goal_runner(phase, prompt, workspace, attempt_dir, session_id):
            seen_workspace.append(workspace)
            if phase == "goal_generator":
                self.assertTrue((workspace / "audit-output" / "QUESTION_LOG.md").is_file())
                self.assertIn("outcome=rejected", (workspace / "audit-output" / "QUESTION_LOG.md").read_text())
                self.assertTrue((workspace / "audit-output" / "GOALS.md").is_file())
                (workspace / "audit-tests").mkdir(exist_ok=True)
                (workspace / "audit-tests" / "exploit.test.js").write_text("// exploit\n")
                return lane_report([MATCHING]), "session-1"
            return json.dumps({"verdict": "done", "reason": "exploit and control ran"}), None

        verified: list[dict] = []

        def verifier(candidate, question, workspace, work_dir):
            verified.append({"candidate": candidate, "question": question})
            return confirmed(question["id"], candidate)

        with mock.patch.object(hunt_replay, "render_question_catalog", return_value="# Q\n"):
            report = run_goal_replay(
                COOKIE, baseline_root=self.output / "new", baseline_implementation="new",
                output_root=self.output / "goal", runner=runner, goal_runner=goal_runner,
                verification_runner=verifier, runs=1, trial_seeds=[10001],
            )
        result = report["results"][0]
        self.assertEqual(phases, ["goal_architect", "goal_critic"])
        self.assertEqual(result["implementation"], GOAL_IMPLEMENTATION)
        self.assertEqual(result["goal_lane"]["goal_status"]["outcome"], "done")
        self.assertTrue(result["goal_lane"]["production_gate_passed"])
        self.assertTrue(result["goal_lane"]["score"]["chain"])
        self.assertTrue(result["invariant_to_verified_root_cause"]["passed"])
        self.assertEqual(verified[0]["question"]["enforcement_points"][0]["symbol"], "serialize")
        self.assertEqual(result["cost"]["total_tokens"], 2000)
        run_root = self.output / "goal" / COOKIE.name / "run-01"
        for path in (
            "score.json", "question-program/catalog.json", "goal-program/catalog.json",
            "goal-program/security-goal.json", "goal-lane/generator-goal.json",
            "goal-lane/turn-01-prompt.txt", "goal-lane/judge-01-prompt.txt",
            "goal-lane/workspace/audit-tests/exploit.test.js",
        ):
            self.assertTrue((run_root / path).is_file(), path)
        security_goal = json.loads((run_root / "goal-program/security-goal.json").read_text())
        self.assertEqual(security_goal["question_refs"], ["qi-001"])
        self.assertIn("node --test audit-tests/", security_goal["goal_condition"])
        evidence = validate_evidence_manifest(fixture=self.fixture, root=COOKIE)
        _assert_blinded_prompts(fixture=self.fixture, evidence=evidence, run_root=run_root)
        self.assertNotEqual(seen_workspace[0], COOKIE / "workspace")

    def test_goal_program_rejection_is_recorded_without_running_the_lane(self) -> None:
        def runner(phase, prompt, work_dir):
            if "critic" in phase:
                return json.dumps({
                    "schema_version": 1, "verdict": "fail",
                    "issues": [{"goal_id": "goal-001", "kind": "generic", "reason": "too generic",
                                "source_refs": ["index.js:111"]}],
                    "omitted_goals": [],
                })
            return json.dumps(architect_document())

        def goal_runner(*args):
            raise AssertionError("the lane must not run after a goal program failure")

        with mock.patch.object(hunt_replay, "render_question_catalog", return_value="# Q\n"):
            report = run_goal_replay(
                COOKIE, baseline_root=self.output / "new", baseline_implementation="new",
                output_root=self.output / "goal", runner=runner, goal_runner=goal_runner,
                verification_runner=lambda *args: {}, runs=1, trial_seeds=[10001],
            )
        lane = report["results"][0]["goal_lane"]
        self.assertEqual(lane["stage"], "goal_program")
        self.assertFalse(lane["executed"])
        self.assertFalse(lane["production_gate_passed"])
        self.assertIn("rejected the twice-revised program", lane["error"])

    def test_paired_evaluation_requires_question_baseline_and_goal_runner(self) -> None:
        with self.assertRaises(ValueError):
            run_paired_evaluation(
                [COOKIE], runner=lambda *a: "", output_root=self.output, runs=1,
                baseline="old", candidate=GOAL_IMPLEMENTATION, goal_runner=lambda *a: ("", None),
            )
        with self.assertRaises(ValueError):
            run_paired_evaluation(
                [COOKIE], runner=lambda *a: "", output_root=self.output, runs=1,
                baseline="new", candidate=GOAL_IMPLEMENTATION,
            )
        with self.assertRaises(ValueError):
            run_goal_replay(
                COOKIE, baseline_root=self.output / "old", baseline_implementation="old",
                output_root=self.output / "goal", runner=lambda *a: "",
                goal_runner=lambda *a: ("", None), verification_runner=lambda *a: {},
            )


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import copy
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest
import json


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))

from claim_program import (  # noqa: E402
    ClaimProgram,
    MANDATORY_GATES,
    expected_disposition,
    question_outcomes_from_events,
)
import huntctl  # noqa: E402


def load_workflow_validator():
    path = ROOT / "vendor" / "server-skills" / "hunt" / "scripts" / "validate_evidence_workflow.py"
    spec = importlib.util.spec_from_file_location("portable_workflow_validator", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def gate(status: str = "pass", reason: str = "The gate was checked.") -> dict:
    return {
        "status": status,
        "reason": reason,
        "evidence": [] if status == "unknown" else ["audit-output/receipt.json:1 checked gate"],
    }


def eligible_claim() -> dict:
    gates = {name: gate() for name in MANDATORY_GATES}
    gates["mechanism"]["evidence"] = ["src/app.py:1 nominal amount reaches the transfer"]
    return {
        "schema_version": 1,
        "evaluation_mode": "bounty",
        "claims": [{
            "id": "claim-001",
            "title": "Attacker extracts protocol assets",
            "lead_id": "lead-001",
            "question_refs": ["qi-001", "qi-002"],
            "requires_all": ["qi-001", "qi-002"],
            "impact_class": "theft",
            "claimed_severity": "high",
            "gates": gates,
            "economics": {
                "denomination": "TOKEN",
                "attacker_asset_delta": "10",
                "victim_asset_delta": "-10",
                "attacker_cost": "1",
                "beneficiary_control": "attacker",
                "equation": "attacker_net = 10 - 1 = 9; victim_net = -10",
                "evidence": ["audit-tests/Claim.t.sol:40 balance assertions"],
            },
            "target_equivalence": {
                "production_target": "BridgeToken",
                "harness_target": "BridgeToken",
                "substitutions": [],
            },
            "poc": {
                "command": "forge test --match-contract ClaimTest",
                "exploit_test": "testExploit()",
                "control_test": "testControl()",
                "observed_result": "Exploit and intended-success control both passed.",
            },
            "fix_assessment": {
                "status": "not_proposed",
                "reason": "No fix is proposed before claim validation.",
                "evidence": [],
                "regression_command": "",
            },
            "disposition": "eligible_finding",
        }],
    }


class ClaimProgramTests(unittest.TestCase):
    def test_generator_prompt_embeds_typed_claim_contract(self) -> None:
        manifest = {
            "schema_version": 1,
            "name": "fixture",
            "chain": "generic",
            "adapter": "generic-source",
            "repository": {
                "url": "local-git://fixture", "commit": "0" * 40,
                "tree": "1" * 40,
            },
            "authorization": {"source_url": "local-git://fixture"},
            "scope": {"include": ["src/app.py"], "exclude": []},
            "build": {"expected_framework": "generic"},
            "generated_security_goal": {
                "id": "goal-001", "surface": "surface-001",
                "goal_condition": "/goal prove the bounded outcome",
                "max_turns": 4, "origin": "goal_program",
                "catalog_sha256": "a" * 64,
                "question_refs": ["qi-001"],
            },
        }
        prompt = huntctl.generator_prompt(
            manifest, "0" * 40, "1" * 40, "balanced", workspace="/workspace",
        )
        self.assertIn("Typed claim-promotion contract", prompt)
        self.assertIn("CLAIMS.json", prompt)
        self.assertIn("Allowed concrete question dependencies: qi-001", prompt)

    def test_production_prompt_distinguishes_gate_from_target_mapping(self) -> None:
        prompt = huntctl.claim_program_instructions({})
        self.assertIn("`gates.target_equivalence`", prompt)
        self.assertIn("distinct top-level target_equivalence", prompt)
        self.assertIn("never prefix it with a synthetic `mapped/`", prompt)

    def validate(self, value: dict, **overrides):
        kwargs = {
            "question_ids": {"qi-001", "qi-002"},
            "question_outcomes": {"qi-001": "surviving", "qi-002": "surviving"},
            "lead_ids": {"lead-001"},
            "evaluation_mode": value["evaluation_mode"],
        }
        kwargs.update(overrides)
        return ClaimProgram.validate_document(value, **kwargs)

    def test_eligible_claim_requires_every_gate_and_question(self) -> None:
        value = eligible_claim()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "src").mkdir()
            (root / "src" / "app.py").write_text("transfer(nominal)\n")
            self.assertIs(self.validate(value, source_root=root), value)

        with self.assertRaisesRegex(ValueError, "every required question survives"):
            self.validate(
                value,
                question_outcomes={"qi-001": "surviving", "qi-002": "falsified"},
            )

        missing = copy.deepcopy(value)
        missing["claims"] = []
        with self.assertRaisesRegex(ValueError, "cover every lead exactly once"):
            self.validate(missing)

    def test_fee_token_mock_case_is_defensive_hardening_not_high(self) -> None:
        value = eligible_claim()
        claim = value["claims"][0]
        claim["gates"]["attacker_control"] = gate(
            "fail", "Only the trusted owner can register the token.",
        )
        claim["gates"]["target_equivalence"] = gate(
            "fail", "The fee behavior exists only in the mock.",
        )
        claim["gates"]["production_reachability"] = gate(
            "unknown", "No deployment or registered pair was established.",
        )
        claim["gates"]["impact"] = gate(
            "fail", "The attacker loses one token per cycle.",
        )
        claim["gates"]["scope"] = gate(
            "fail", "The component and claimed High impact are not in program scope.",
        )
        claim["gates"]["exploit_poc"] = gate(
            "fail", "The mock reproduces a discrepancy but no attacker-positive exploit.",
        )
        claim["gates"]["negative_control"] = gate(
            "unknown", "No production-equivalent negative control was executed.",
        )
        claim["economics"].update({
            "attacker_asset_delta": "-1",
            "victim_asset_delta": "-1",
            "attacker_cost": "0",
            "beneficiary_control": "third_party",
            "equation": "attacker_net = -1; victim_net = -1; fee_sink = 2",
        })
        claim["target_equivalence"]["harness_target"] = "FeeTokenMock"
        claim["target_equivalence"]["substitutions"] = [{
            "component": "transfer fee hook",
            "security_relevant": True,
            "present_in_production": False,
            "evidence": "src/BridgeToken.sol:1 standard ERC20 has no fee hook",
        }]
        claim["poc"] = {
            "command": "forge test --match-test testConditionalMismatch",
            "exploit_test": "",
            "control_test": "",
            "observed_result": "The mock reproduces only the conditional discrepancy.",
        }
        claim["claimed_severity"] = "informational"
        claim["disposition"] = "defensive_hardening"
        self.assertIs(self.validate(value), value)
        self.assertEqual(expected_disposition(claim["gates"]), "defensive_hardening")

        claim["claimed_severity"] = "high"
        with self.assertRaisesRegex(ValueError, "cannot carry bounty severity"):
            self.validate(value)

    def test_mock_only_security_behavior_cannot_pass_equivalence(self) -> None:
        value = eligible_claim()
        claim = value["claims"][0]
        claim["target_equivalence"]["substitutions"] = [{
            "component": "fee hook",
            "security_relevant": True,
            "present_in_production": False,
            "evidence": "src/BridgeToken.sol:1 no fee hook exists",
        }]
        with self.assertRaisesRegex(ValueError, "mock-only substitution"):
            self.validate(value)

        value = eligible_claim()
        value["claims"][0]["target_equivalence"]["harness_target"] = "FeeTokenMock"
        with self.assertRaisesRegex(ValueError, "enumerate substitutions"):
            self.validate(value)

    def test_theft_gate_requires_positive_attacker_net(self) -> None:
        value = eligible_claim()
        value["claims"][0]["economics"]["attacker_asset_delta"] = "0"
        with self.assertRaisesRegex(ValueError, "positive attacker net"):
            self.validate(value)

        value = eligible_claim()
        value["claims"][0]["economics"]["beneficiary_control"] = "third_party"
        with self.assertRaisesRegex(ValueError, "attacker beneficiary control"):
            self.validate(value)

    def test_unknown_gate_becomes_needs_live(self) -> None:
        value = eligible_claim()
        claim = value["claims"][0]
        claim["gates"]["production_reachability"] = gate(
            "unknown", "No primary deployment artifact is available.",
        )
        claim["disposition"] = "needs_live"
        claim["claimed_severity"] = "unrated"
        self.assertIs(self.validate(value), value)

    def test_source_audit_cannot_assign_bounty_severity(self) -> None:
        value = eligible_claim()
        value["evaluation_mode"] = "source_audit"
        with self.assertRaisesRegex(ValueError, "source-audit claims must remain unrated"):
            self.validate(value)

    def test_question_receipts_are_conjunctive_and_falsification_dominates(self) -> None:
        events = [
            {"event": "completed", "question_id": "qi-001", "receipt": {"outcome": "surviving"}},
            {"event": "completed", "question_id": "qi-001", "receipt": {"outcome": "falsified"}},
            {"event": "completed", "question_id": "qi-002", "receipt": {"outcome": "surviving"}},
        ]
        self.assertEqual(question_outcomes_from_events(events), {
            "qi-001": "falsified", "qi-002": "surviving",
        })

    def test_execution_binds_distinct_named_exploit_and_control(self) -> None:
        value = eligible_claim()
        verifier = {"poc_tests": {"tests": [
            {"test": "ClaimTest::testExploit()", "status": "passed"},
            {"test": "ClaimTest::testControl()", "status": "passed"},
        ]}}
        result = ClaimProgram.verify_execution(value, verifier)
        self.assertTrue(result["all_eligible_passed"])
        verifier["poc_tests"]["tests"].pop()
        self.assertFalse(ClaimProgram.verify_execution(value, verifier)["all_eligible_passed"])

    def test_judge_cannot_accept_noneligible_or_failed_gate(self) -> None:
        value = eligible_claim()
        review = {
            "claim_id": "claim-001",
            "gate_results": {name: "pass" for name in MANDATORY_GATES},
            "verdict": "accept",
            "evidence": ["claim receipt and raw source agree"],
        }
        judge = {
            "verdict": "accept_for_human_review",
            "accepted_candidates": ["claim-001"],
            "candidate_reviews": [review],
        }
        self.assertIs(ClaimProgram.validate_judge(judge, value), judge)
        review["gate_results"]["impact"] = "fail"
        with self.assertRaisesRegex(ValueError, "non-passing gate"):
            ClaimProgram.validate_judge(judge, value)

    def test_controller_handoff_binds_candidate_lead_and_question_receipts(self) -> None:
        value = eligible_claim()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            audit = root / "audit-output"
            audit.mkdir()
            (root / "src").mkdir()
            (root / "src" / "app.py").write_text("transfer(nominal)\n")
            claim = value["claims"][0]
            for gate_name in (
                "attacker_control", "target_equivalence", "production_reachability",
            ):
                claim["gates"][gate_name]["evidence"] = [
                    f"src/app.py:1 {gate_name} was traced in the mapped target"
                ]
            claim["gates"]["scope"]["evidence"] = [
                "src/app.py:1 component listed by https://example.com/scope with theft impact"
            ]
            (audit / "CLAIMS.json").write_text(json.dumps(value))
            question_events = [
                {"event": "generated", "question_id": question_id}
                for question_id in ("qi-001", "qi-002")
            ] + [
                {
                    "event": "completed",
                    "question_id": question_id,
                    "receipt": {"outcome": "surviving"},
                }
                for question_id in ("qi-001", "qi-002")
            ]
            (audit / "QUESTION_LOG.jsonl").write_text(
                "".join(json.dumps(item) + "\n" for item in question_events)
            )
            (audit / "LEADS.jsonl").write_text(
                json.dumps({"id": "lead-001", "status": "candidate"}) + "\n"
            )
            manifest = {
                "repository": {"url": "https://github.com/example/project", "commit": "0" * 40},
                "authorization": {"source_url": "https://example.com/scope"},
                "scope": {"include": ["src/app.py"], "exclude": []},
            }
            document, summary = huntctl.validate_claim_handoff(root, manifest)
            self.assertEqual(document, value)
            self.assertEqual(summary["eligible_claim_count"], 1)

            value["claims"][0]["gates"]["scope"] = gate(
                "fail", "The component is not eligible.",
            )
            value["claims"][0]["disposition"] = "defensive_hardening"
            value["claims"][0]["claimed_severity"] = "informational"
            (audit / "CLAIMS.json").write_text(json.dumps(value))
            with self.assertRaisesRegex(ValueError, "candidate but claim disposition"):
                huntctl.validate_claim_handoff(root, manifest)

    def test_portable_workflow_validator_requires_claim_envelope(self) -> None:
        validator = load_workflow_validator()
        with tempfile.TemporaryDirectory() as temp:
            audit = Path(temp)
            for filename in validator.REQUIRED_MARKDOWN:
                (audit / filename).write_text("# Complete\n")
            coverage = [
                {
                    "id": "cell-001", "component": "hub", "surface": "swap",
                    "invariant": "value conserved", "status": "planned", "evidence": [],
                },
                {
                    "id": "cell-001", "component": "hub", "surface": "swap",
                    "invariant": "value conserved", "status": "tested_no_issue",
                    "evidence": ["src/Hub.sol:1 checked"],
                },
            ]
            (audit / "COVERAGE.jsonl").write_text(
                "".join(json.dumps(item) + "\n" for item in coverage)
            )
            (audit / "APPROACHES.jsonl").write_text(json.dumps({
                "id": "approach-001", "family": "accounting", "mechanism": "delta",
                "surface": "swap", "status": "closed", "evidence": [],
            }) + "\n")
            (audit / "LEADS.jsonl").write_text("")
            (audit / "CLAIMS.json").write_text(json.dumps({
                "schema_version": 1, "evaluation_mode": "source_audit", "claims": [],
            }))
            self.assertEqual(validator.validate(audit)["result"], "passed")
            (audit / "CLAIMS.json").unlink()
            failed = validator.validate(audit)
            self.assertEqual(failed["result"], "failed")
            self.assertIn("missing CLAIMS.json", failed["errors"])

    def test_controller_requires_a_claim_for_rejected_terminal_lead(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            audit = root / "audit-output"
            audit.mkdir()
            (audit / "CLAIMS.json").write_text(json.dumps({
                "schema_version": 1,
                "evaluation_mode": "bounty",
                "claims": [],
            }))
            (audit / "QUESTION_LOG.jsonl").write_text("")
            (audit / "LEADS.jsonl").write_text(json.dumps({
                "id": "lead-001", "status": "rejected",
            }) + "\n")
            manifest = {
                "repository": {"url": root.as_uri(), "commit": "0" * 40},
                "authorization": {"source_url": root.as_uri()},
                "scope": {"include": [], "exclude": []},
            }
            with self.assertRaisesRegex(ValueError, "cover every lead exactly once"):
                huntctl.validate_claim_handoff(root, manifest)


if __name__ == "__main__":
    unittest.main()

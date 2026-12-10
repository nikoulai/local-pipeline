import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
from investigation_program import InvestigationProgram, VIABILITY_GATES


def viability(*, unknown: str | None = None, failed: str | None = None) -> dict:
    value = {}
    for gate in VIABILITY_GATES:
        status = "pass"
        evidence = [f"owned receipt for {gate}"]
        if gate == unknown:
            status, evidence = "unknown", []
        if gate == failed:
            status = "fail"
        value[gate] = {
            "status": status,
            "reason": f"bounded assessment for {gate}",
            "evidence": evidence,
        }
    return value


def worker(*, unknown: str | None = None, failed: str | None = None,
           outcome: str = "surviving") -> dict:
    candidates = []
    if outcome == "surviving":
        status = "rejected" if failed else ("needs_live" if unknown else "candidate")
        candidates.append({
            "question_id": "qi-001",
            "assumption_id": "as-001",
            "status": status,
            "viability": viability(unknown=unknown, failed=failed),
        })
    return {
        "pass": "initial",
        "candidates": candidates,
        "question_receipts": [{
            "question_id": "qi-001",
            "assumption_id": "as-001",
            "mechanism_id": "authority.guard",
            "outcome": outcome,
            "source_locations": [{
                "path": "src/auth.py", "symbol": "authorize", "lines": "10-20",
            }],
        }],
    }


class InvestigationProgramTests(unittest.TestCase):
    def test_failed_gate_rejects_candidate_and_stops(self) -> None:
        result = worker(failed="attacker_control")
        InvestigationProgram.validate_result(result=result, question_ids={"qi-001"})
        decision = InvestigationProgram.advance(
            passes=[result], question_ids={"qi-001"}, max_followups=2,
        )
        self.assertEqual(decision["action"], "stop")
        self.assertEqual(decision["rejected_candidates"], [{
            "question_id": "qi-001", "failed_gates": ["attacker_control"],
        }])
        self.assertEqual(decision["experiments"], [])

    def test_unknown_gate_selects_one_candidate_specific_experiment(self) -> None:
        result = worker(unknown="attacker_control")
        decision = InvestigationProgram.advance(
            passes=[result], question_ids={"qi-001"}, max_followups=2,
        )
        self.assertEqual(decision["action"], "investigate")
        self.assertEqual(len(decision["experiments"]), 1)
        experiment = decision["experiments"][0]
        self.assertEqual(experiment["question_id"], "qi-001")
        self.assertEqual(experiment["mechanism_id"], "authority.guard")
        self.assertEqual(experiment["gate"], "attacker_control")
        self.assertEqual(experiment["source_receipts"], ["src/auth.py:authorize:10-20"])

    def test_next_pass_moves_to_next_untried_uncertainty(self) -> None:
        first = worker(unknown="attacker_control")
        first_decision = InvestigationProgram.advance(
            passes=[first], question_ids={"qi-001"}, max_followups=2,
        )
        second = worker(unknown="production_reachability")
        second["pass"] = "subtle"
        decision = InvestigationProgram.advance(
            passes=[first, second], question_ids={"qi-001"}, max_followups=2,
            prior_decisions=[first_decision],
        )
        self.assertEqual(decision["action"], "investigate")
        self.assertEqual(decision["experiments"][0]["gate"], "production_reachability")

    def test_resolved_candidate_hands_off_without_more_calls(self) -> None:
        decision = InvestigationProgram.advance(
            passes=[worker()], question_ids={"qi-001"}, max_followups=2,
        )
        self.assertEqual(decision["action"], "handoff")
        self.assertEqual(decision["ready_candidates"], ["qi-001"])
        self.assertEqual(decision["experiments"], [])

    def test_exhausted_budget_structurally_defers(self) -> None:
        first = worker(unknown="attacker_control")
        first_decision = InvestigationProgram.advance(
            passes=[first], question_ids={"qi-001"}, max_followups=2,
        )
        second = worker(unknown="production_reachability")
        second["pass"] = "subtle"
        second_decision = InvestigationProgram.advance(
            passes=[first, second], question_ids={"qi-001"}, max_followups=2,
            prior_decisions=[first_decision],
        )
        third = worker(unknown="production_reachability")
        third["pass"] = "other_classes"
        decision = InvestigationProgram.advance(
            passes=[first, second, third], question_ids={"qi-001"}, max_followups=2,
            prior_decisions=[first_decision, second_decision],
        )
        self.assertEqual(decision["action"], "defer")
        self.assertEqual(decision["followups_remaining"], 0)
        self.assertEqual(decision["unknown_gates"], [{
            "question_id": "qi-001", "gates": ["production_reachability"],
        }])

    def test_source_falsification_stops_without_candidate(self) -> None:
        decision = InvestigationProgram.advance(
            passes=[worker(outcome="falsified")],
            question_ids={"qi-001"}, max_followups=2,
        )
        self.assertEqual(decision["action"], "stop")
        self.assertEqual(decision["falsified_questions"], ["qi-001"])

    def test_legacy_migration_never_manufactures_a_pass(self) -> None:
        result = worker(unknown="attacker_control")
        del result["candidates"][0]["viability"]
        result["candidates"][0]["status"] = "lead"
        migrated = InvestigationProgram.migrate_legacy_result(result)
        self.assertEqual(migrated["candidates"][0]["status"], "needs_live")
        self.assertEqual(
            {item["status"] for item in migrated["candidates"][0]["viability"].values()},
            {"unknown"},
        )

    def test_malformed_or_inconsistent_gate_fails_closed(self) -> None:
        result = worker(unknown="attacker_control")
        result["candidates"][0]["viability"]["attacker_control"]["status"] = "pass"
        result["candidates"][0]["viability"]["attacker_control"]["evidence"] = []
        with self.assertRaisesRegex(ValueError, "requires evidence"):
            InvestigationProgram.validate_result(result=result, question_ids={"qi-001"})


if __name__ == "__main__":
    unittest.main()

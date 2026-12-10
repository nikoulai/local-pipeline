from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))

from claim_program import MANDATORY_GATES  # noqa: E402
from submission_readiness import SubmissionReadiness  # noqa: E402
import huntctl  # noqa: E402


def claims_document() -> dict:
    return {
        "schema_version": 1,
        "evaluation_mode": "bounty",
        "claims": [{
            "id": "claim-001",
            "title": "Production-path exploit",
            "disposition": "eligible_finding",
            "poc": {
                "command": "forge test --match-contract ClaimTest",
                "exploit_test": "testExploit()",
                "control_test": "testControl()",
                "observed_result": "The exploit and negative control passed.",
            },
        }],
    }


def verifier() -> dict:
    return {
        "claim_execution": {
            "all_eligible_passed": True,
            "claims": [{
                "claim_id": "claim-001",
                "exploit_test": "testExploit()",
                "control_test": "testControl()",
                "exploit_test_passed": True,
                "control_test_passed": True,
                "passed": True,
            }],
        },
    }


def judge() -> dict:
    return {
        "verdict": "accept_for_human_review",
        "candidate_reviews": [{
            "claim_id": "claim-001",
            "gate_results": {name: "pass" for name in MANDATORY_GATES},
            "verdict": "accept",
            "evidence": ["independent source and execution review passed"],
        }],
    }


def prior_art(assessment: str = "no_close_match") -> dict:
    return {
        "status": "completed",
        "candidate_matches": [{
            "claim_id": "claim-001",
            "candidate": "Production-path exploit",
            "queries": ["state transition authorization invariant"],
            "matching_finding_ids": [],
            "assessment": assessment,
            "human_review": "No matching root cause was found.",
        }],
        "notes": [],
    }


def policy_checks() -> list[dict]:
    return [
        {
            "category": "official_impact",
            "source": "official program scope",
            "clause": "Direct theft of user funds is in scope.",
            "assessment": "The observed victim loss maps exactly to this impact.",
            "blocking": False,
        },
        {
            "category": "intended_behavior",
            "source": "official intended-behavior section",
            "clause": "No listed intended behavior permits this transition.",
            "assessment": "The exploit bypass is distinct from documented behavior.",
            "blocking": False,
        },
        {
            "category": "trust_assumptions",
            "source": "official trust-assumptions section",
            "clause": "The attacker starts without a privileged role.",
            "assessment": "The tested attacker is not a trusted actor.",
            "blocking": False,
        },
        {
            "category": "out_of_scope",
            "source": "official exclusions",
            "clause": "The attack needs no excluded primitive or leaked key.",
            "assessment": "No exclusion applies to the tested path.",
            "blocking": False,
        },
    ]


def novelty_sources() -> list[dict]:
    result = []
    for category in (
        "official_known_issues",
        "repository_comments",
        "public_issues_prs",
        "public_audits",
        "local_findings",
        "external_prior_art",
    ):
        result.append({
            "category": category,
            "locator": f"review source for {category}",
            "status": "checked",
            "result": "No matching root cause was found.",
        })
    result.append({
        "category": "private_competition_reports",
        "locator": "platform private reports",
        "status": "unavailable",
        "result": "Private submissions are not visible to researchers.",
    })
    return result


def review() -> dict:
    return {
        "schema_version": 1,
        "claims": [{
            "claim_id": "claim-001",
            "integrated_real_system_poc": {
                "status": "pass",
                "reason": "One test drives the complete production verifier and state transition.",
                "evidence": ["audit-tests/Claim.t.sol and verifier receipt"],
                "command": "forge test --match-contract ClaimTest",
                "exploit_test": "testExploit()",
                "control_test": "testControl()",
                "observed_result": "The exploit and negative control passed.",
                "production_configuration": "Competition-pinned production configuration",
                "production_components": ["real verifier", "real state transition"],
                "same_execution_flow": True,
                "security_relevant_mocks": [],
                "bypassed_causal_steps": [],
            },
            "non_intended_impact": {
                "status": "pass",
                "reason": "A distinct victim loses assets outside documented behavior.",
                "evidence": ["PoC victim balance delta and official scope clauses"],
                "victim": "Alice, an unrelated depositor",
                "concrete_harm": "Alice loses 10 TOKEN to Mallory",
                "quantification": "victim_delta=-10; attacker_net=+9 after cost",
                "program_impact": "Direct theft of user funds",
                "why_not_intended": "No intended behavior or trusted role authorizes the transfer.",
                "policy_checks": policy_checks(),
            },
            "duplicate_known_issue_check": {
                "status": "pass",
                "reason": "Root-cause searches found no public duplicate or known issue.",
                "evidence": ["saved query log and reviewed source list"],
                "root_cause": "authorization is checked after the irreversible transfer",
                "checked_at": "2026-12-09T12:00:00+00:00",
                "queries": ["late authorization irreversible transfer"],
                "sources": novelty_sources(),
                "matches": [],
                "private_duplicate_risk_acknowledged": True,
            },
            "source_history_review": {
                "status": "pass",
                "reason": "Bounded local history shows the enforcement moved after validation.",
                "evidence": ["saved git log and blame output for src/app.py"],
                "paths": ["src/app.py"],
                "commands": [
                    "git log --follow -- src/app.py",
                    "git blame -L 1,80 -- src/app.py",
                ],
                "commits": ["1" * 40, "2" * 40],
                "observations": [{
                    "path": "src/app.py",
                    "symbol": "apply_transfer",
                    "commit": "2" * 40,
                    "change": "The authorization check moved after the irreversible transfer.",
                    "intended_behavior_assessment": "regression_evidence",
                }],
                "conclusion": "regression",
            },
            "adversarial_review": {
                "status": "pass",
                "reason": "A fresh reviewer tried to disprove reachability and impact.",
                "evidence": ["independent kill-review receipt"],
                "reviewer": "fresh-review-session",
                "independent": True,
                "objections": [{
                    "objection": "The attacker may already need the claimed privilege.",
                    "resolution": "The production entry point is public and the PoC uses no privileged role.",
                    "resolved": True,
                    "evidence": ["entry-point trace and attacker setup"],
                }],
            },
            "submission_cost": {
                "amount_usd": "15",
                "user_approved": True,
            },
        }],
    }


class SubmissionReadinessTests(unittest.TestCase):
    def evaluate(self, value: dict | None, *, art: dict | None = None) -> dict:
        return SubmissionReadiness.evaluate(
            value,
            claims_document=claims_document(),
            verifier=verifier(),
            judge_a=judge(),
            judge_b=judge(),
            prior_art=art or prior_art(),
        )

    def test_complete_real_system_review_is_ready(self) -> None:
        result = self.evaluate(review())
        self.assertEqual(result["verdict"], "ready")
        self.assertEqual(result["ready_claims"], ["claim-001"])

    def test_normal_run_without_post_judging_review_stays_blocked(self) -> None:
        result = self.evaluate(None)
        self.assertEqual(result["verdict"], "blocked")
        self.assertIn("SUBMISSION_REVIEW.json", result["claims"][0]["blockers"][0])

    def test_split_mock_verifier_flow_cannot_be_marked_integrated(self) -> None:
        value = review()
        poc = value["claims"][0]["integrated_real_system_poc"]
        poc["same_execution_flow"] = False
        poc["security_relevant_mocks"] = ["verifier verdict forced to PI_MISMATCH"]
        poc["bypassed_causal_steps"] = ["registration and finalized root seeded directly"]
        with self.assertRaisesRegex(ValueError, "split proof flows"):
            self.evaluate(value)

    def test_intmax_rejection_pattern_is_blocked_by_all_three_primary_gates(self) -> None:
        value = review()
        item = value["claims"][0]
        integrated = item["integrated_real_system_poc"]
        integrated.update({
            "status": "fail",
            "reason": "The rollup test dictates a mock verifier verdict and seeds state.",
            "same_execution_flow": False,
            "security_relevant_mocks": ["setFraudVerdict(4)"],
            "bypassed_causal_steps": ["channel registration and finalized root seeded directly"],
        })
        impact = item["non_intended_impact"]
        impact["status"] = "fail"
        impact["reason"] = "The only demonstrated effect is the documented one-shot timeout delay."
        impact["policy_checks"][1]["blocking"] = True
        novelty = item["duplicate_known_issue_check"]
        novelty["status"] = "fail"
        novelty["reason"] = "The root cause matches earlier competition report #104977."
        novelty["matches"] = [{
            "locator": "competition report #104977",
            "relationship": "duplicate",
            "reason": "Both advance lastPostedBlock before channel signatures are verified.",
            "evidence": ["triage root-cause match"],
        }]
        result = self.evaluate(value, art=prior_art("likely_related"))
        self.assertEqual(result["verdict"], "blocked")
        blockers = result["claims"][0]["blockers"]
        self.assertIn("integrated_real_system_poc is fail", blockers)
        self.assertIn("non_intended_impact is fail", blockers)
        self.assertIn("duplicate_known_issue_check is fail", blockers)
        self.assertTrue(any("prior-art" in blocker for blocker in blockers))

    def test_paid_submission_needs_explicit_user_approval(self) -> None:
        value = review()
        value["claims"][0]["submission_cost"]["user_approved"] = False
        result = self.evaluate(value)
        self.assertEqual(result["verdict"], "blocked")
        self.assertTrue(any("$15" in blocker for blocker in result["claims"][0]["blockers"]))

    def test_intended_source_history_blocks_submission(self) -> None:
        value = review()
        history = value["claims"][0]["source_history_review"]
        history["status"] = "fail"
        history["conclusion"] = "intended"
        history["reason"] = "The behavior was introduced deliberately and preserved by tests."
        history["observations"][0]["intended_behavior_assessment"] = (
            "intended_behavior_evidence"
        )
        result = self.evaluate(value)
        self.assertEqual(result["verdict"], "blocked")
        self.assertIn("source_history_review is fail", result["claims"][0]["blockers"])

    def test_passing_source_history_requires_log_and_change_evidence(self) -> None:
        value = review()
        value["claims"][0]["source_history_review"]["commands"] = [
            "git status --short",
        ]
        with self.assertRaisesRegex(ValueError, "git log or rev-list"):
            self.evaluate(value)

    def test_ambiguous_source_history_fails_closed(self) -> None:
        value = review()
        history = value["claims"][0]["source_history_review"]
        history["status"] = "unknown"
        history["conclusion"] = "ambiguous"
        history["reason"] = "The bounded ancestry does not establish intent."
        history["observations"][0]["intended_behavior_assessment"] = "ambiguous"
        result = self.evaluate(value)
        self.assertEqual(result["verdict"], "blocked")
        self.assertIn("source_history_review is unknown", result["claims"][0]["blockers"])

    def test_source_history_must_cover_claim_source_citations(self) -> None:
        claims = claims_document()
        claims["claims"][0]["gates"] = {
            "mechanism": {
                "status": "pass",
                "reason": "The source mechanism is present.",
                "evidence": ["src/other.py:41 authorization follows the transfer"],
            },
        }
        with self.assertRaisesRegex(ValueError, "omits claim source paths: src/other.py"):
            SubmissionReadiness.evaluate(
                review(), claims_document=claims, verifier=verifier(),
                judge_a=judge(), judge_b=judge(), prior_art=prior_art(),
            )

    def test_related_prior_art_can_clear_only_with_documented_nonduplicate_resolution(self) -> None:
        value = review()
        value["claims"][0]["duplicate_known_issue_check"]["matches"] = [{
            "locator": "public finding 123",
            "relationship": "related_not_duplicate",
            "reason": "It shares a symptom but has a different root control and remediation.",
            "evidence": ["side-by-side root-cause comparison"],
        }]
        result = self.evaluate(value, art=prior_art("weakly_related"))
        self.assertEqual(result["verdict"], "ready")

    def test_controller_command_writes_ready_receipt_from_normalized_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run_dir = Path(temp) / "run"
            artifacts = run_dir / "artifacts"
            artifacts.mkdir(parents=True)
            (run_dir / "repo").mkdir()
            (run_dir / "manifest.json").write_text(json.dumps({"schema_version": 1}))
            (artifacts / "verifier.json").write_text(json.dumps(verifier()))
            (artifacts / "judge-a.json").write_text(json.dumps(judge()))
            (artifacts / "judge-b.json").write_text(json.dumps(judge()))
            (artifacts / "prior-art.json").write_text(json.dumps(prior_art()))
            review_path = Path(temp) / "SUBMISSION_REVIEW.json"
            review_path.write_text(json.dumps(review()))
            with (
                mock.patch.object(huntctl, "_submission_run", return_value=run_dir),
                mock.patch.object(
                    huntctl, "validate_claim_handoff",
                    return_value=(claims_document(), {"result": "passed"}),
                ),
                mock.patch("builtins.print"),
            ):
                huntctl.cmd_submission_check(argparse.Namespace(run="latest", review=str(review_path)))
            receipt = json.loads((artifacts / "submission-readiness.json").read_text())
            self.assertEqual(receipt["verdict"], "ready")


if __name__ == "__main__":
    unittest.main()

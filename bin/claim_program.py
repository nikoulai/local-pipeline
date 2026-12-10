"""Typed exploit-claim promotion gates for the local security pipeline.

Question and worker output can establish a real code mechanism without establishing
an attacker-reachable, in-scope security impact.  This module keeps those states
separate and makes promotion to ``eligible_finding`` a deterministic conjunction.
"""

from __future__ import annotations

from decimal import Decimal, InvalidOperation
from pathlib import Path
import re
from typing import Any


MANDATORY_GATES = (
    "mechanism",
    "attacker_control",
    "target_equivalence",
    "production_reachability",
    "impact",
    "scope",
    "exploit_poc",
    "negative_control",
)
GATE_STATUSES = frozenset({"pass", "fail", "unknown"})
DISPOSITIONS = frozenset({
    "eligible_finding", "defensive_hardening", "needs_live",
    "insufficient_evidence", "rejected",
})
IMPACT_CLASSES = frozenset({
    "theft", "griefing", "insolvency", "authority", "availability",
    "validity", "agreement", "other",
})
SEVERITIES = frozenset({"critical", "high", "medium", "low", "informational", "unrated"})
EVALUATION_MODES = frozenset({"bounty", "source_audit"})
QUESTION_OUTCOMES = frozenset({"surviving", "falsified", "blocked"})
_SOURCE_OBSERVATION = re.compile(
    r"(?:^|\s)(?P<path>[A-Za-z0-9_.@/+\-]+):(?P<first>[0-9]+)"
    r"(?:-(?P<last>[0-9]+))?\s+(?P<observation>\S.*)$"
)


def _string(value: Any, *, label: str, allow_empty: bool = False,
            max_chars: int = 2_000) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string")
    result = value.strip()
    if not allow_empty and not result:
        raise ValueError(f"{label} must be non-empty")
    if len(result) > max_chars:
        raise ValueError(f"{label} exceeds {max_chars} characters")
    return result


def _strings(value: Any, *, label: str, allow_empty: bool = False) -> list[str]:
    if not isinstance(value, list) or (not allow_empty and not value):
        raise ValueError(f"{label} must be {'a' if allow_empty else 'a non-empty'} string list")
    result = [_string(item, label=f"{label}[{index}]") for index, item in enumerate(value)]
    if len(result) != len(set(result)):
        raise ValueError(f"{label} must not contain duplicates")
    return result


def _decimal(value: Any, *, label: str) -> Decimal:
    raw = _string(value, label=label, max_chars=120)
    try:
        parsed = Decimal(raw)
    except InvalidOperation as exc:
        raise ValueError(f"{label} must be a finite decimal string") from exc
    if not parsed.is_finite():
        raise ValueError(f"{label} must be a finite decimal string")
    return parsed


def _validate_source_observation(value: str, *, label: str,
                                 source_root: Path | None) -> None:
    match = _SOURCE_OBSERVATION.search(value)
    if match is None:
        raise ValueError(f"{label} must contain path:line and an observation")
    if source_root is None:
        return
    path = source_root / match.group("path")
    if not path.is_file():
        raise ValueError(f"{label} cites a nonexistent source path")
    first = int(match.group("first"))
    last = int(match.group("last") or first)
    line_count = len(path.read_text(errors="replace").splitlines())
    if not 1 <= first <= last <= line_count:
        raise ValueError(f"{label} cites a nonexistent source line")


def expected_disposition(gates: dict[str, dict[str, Any]]) -> str:
    """Derive the only valid disposition from mandatory gate statuses."""
    mechanism = str(gates["mechanism"]["status"])
    if mechanism == "fail":
        return "rejected"
    if mechanism == "unknown":
        return "insufficient_evidence"
    remaining = [str(gates[name]["status"]) for name in MANDATORY_GATES[1:]]
    if "fail" in remaining:
        return "defensive_hardening"
    if "unknown" in remaining:
        return "needs_live"
    return "eligible_finding"


def question_outcomes_from_events(events: list[dict[str, Any]]) -> dict[str, str]:
    """Conservatively aggregate typed worker receipts by question.

    A falsification in any pass dominates. A blocker dominates only when no pass
    falsified the assumption. A question survives only when every recorded typed
    completion says it survived.
    """
    observed: dict[str, list[str]] = {}
    for event in events:
        if not isinstance(event, dict) or event.get("event") != "completed":
            continue
        receipt = event.get("receipt")
        if not isinstance(receipt, dict):
            continue
        question_id = str(event.get("question_id", "")).strip()
        outcome = str(receipt.get("outcome", "")).strip()
        if question_id and outcome in QUESTION_OUTCOMES:
            observed.setdefault(question_id, []).append(outcome)
    result: dict[str, str] = {}
    for question_id, outcomes in observed.items():
        if "falsified" in outcomes:
            result[question_id] = "falsified"
        elif "blocked" in outcomes:
            result[question_id] = "blocked"
        elif outcomes and set(outcomes) == {"surviving"}:
            result[question_id] = "surviving"
    return result


def _validate_gate(value: Any, *, label: str) -> dict[str, Any]:
    fields = {"status", "reason", "evidence"}
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError(f"{label} must contain exactly {sorted(fields)}")
    status = value.get("status")
    if status not in GATE_STATUSES:
        raise ValueError(f"{label}.status is unsupported")
    _string(value.get("reason"), label=f"{label}.reason")
    evidence = _strings(
        value.get("evidence"), label=f"{label}.evidence", allow_empty=status == "unknown",
    )
    if status in {"pass", "fail"} and not evidence:
        raise ValueError(f"{label}.evidence is required for {status}")
    return value


def _validate_economics(value: Any, *, label: str) -> dict[str, Any] | None:
    if value is None:
        return None
    fields = {
        "denomination", "attacker_asset_delta", "victim_asset_delta",
        "attacker_cost", "beneficiary_control", "equation", "evidence",
    }
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError(f"{label} must be null or contain exactly {sorted(fields)}")
    _string(value.get("denomination"), label=f"{label}.denomination")
    _decimal(value.get("attacker_asset_delta"), label=f"{label}.attacker_asset_delta")
    _decimal(value.get("victim_asset_delta"), label=f"{label}.victim_asset_delta")
    cost = _decimal(value.get("attacker_cost"), label=f"{label}.attacker_cost")
    if cost < 0:
        raise ValueError(f"{label}.attacker_cost cannot be negative")
    if value.get("beneficiary_control") not in {
        "attacker", "victim", "third_party", "protocol", "unknown",
    }:
        raise ValueError(f"{label}.beneficiary_control is unsupported")
    _string(value.get("equation"), label=f"{label}.equation")
    _strings(value.get("evidence"), label=f"{label}.evidence")
    return value


def _validate_target_equivalence(value: Any, *, label: str) -> dict[str, Any]:
    fields = {"production_target", "harness_target", "substitutions"}
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError(f"{label} must contain exactly {sorted(fields)}")
    _string(value.get("production_target"), label=f"{label}.production_target")
    _string(value.get("harness_target"), label=f"{label}.harness_target")
    substitutions = value.get("substitutions")
    if not isinstance(substitutions, list):
        raise ValueError(f"{label}.substitutions must be a list")
    fields = {"component", "security_relevant", "present_in_production", "evidence"}
    for index, item in enumerate(substitutions):
        item_label = f"{label}.substitutions[{index}]"
        if not isinstance(item, dict) or set(item) != fields:
            raise ValueError(f"{item_label} must contain exactly {sorted(fields)}")
        _string(item.get("component"), label=f"{item_label}.component")
        if not isinstance(item.get("security_relevant"), bool):
            raise ValueError(f"{item_label}.security_relevant must be boolean")
        if not isinstance(item.get("present_in_production"), bool):
            raise ValueError(f"{item_label}.present_in_production must be boolean")
        _string(item.get("evidence"), label=f"{item_label}.evidence")
    return value


def _validate_poc(value: Any, *, label: str) -> dict[str, str]:
    fields = {"command", "exploit_test", "control_test", "observed_result"}
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError(f"{label} must contain exactly {sorted(fields)}")
    return {
        field: _string(value.get(field), label=f"{label}.{field}", allow_empty=True)
        for field in sorted(fields)
    }


def _validate_fix(value: Any, *, label: str) -> dict[str, Any]:
    fields = {"status", "reason", "evidence", "regression_command"}
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError(f"{label} must contain exactly {sorted(fields)}")
    if value.get("status") not in {"pass", "fail", "unknown", "not_proposed"}:
        raise ValueError(f"{label}.status is unsupported")
    _string(value.get("reason"), label=f"{label}.reason")
    evidence = _strings(value.get("evidence"), label=f"{label}.evidence", allow_empty=True)
    regression = _string(
        value.get("regression_command"), label=f"{label}.regression_command",
        allow_empty=True,
    )
    if value["status"] in {"pass", "fail"} and not evidence:
        raise ValueError(f"{label}.evidence is required for a tested fix assessment")
    if value["status"] == "pass" and not regression:
        raise ValueError(f"{label}.regression_command is required when the fix assessment passes")
    return value


class ClaimProgram:
    """Deterministic validation and execution binding for exploit claims."""

    @staticmethod
    def validate_document(
        document: dict[str, Any], *,
        question_ids: set[str],
        question_outcomes: dict[str, str],
        lead_ids: set[str],
        evaluation_mode: str | None = None,
        source_root: Path | None = None,
    ) -> dict[str, Any]:
        top_fields = {"schema_version", "evaluation_mode", "claims"}
        if not isinstance(document, dict) or set(document) != top_fields:
            raise ValueError(f"claim document must contain exactly {sorted(top_fields)}")
        if document.get("schema_version") != 1:
            raise ValueError("claim document schema_version must be 1")
        mode = document.get("evaluation_mode")
        if mode not in EVALUATION_MODES or (evaluation_mode is not None and mode != evaluation_mode):
            raise ValueError("claim document evaluation_mode does not match the run")
        claims = document.get("claims")
        if not isinstance(claims, list):
            raise ValueError("claim document claims must be a list")
        claim_fields = {
            "id", "title", "lead_id", "question_refs", "requires_all",
            "impact_class", "claimed_severity", "gates", "economics",
            "target_equivalence", "poc", "fix_assessment", "disposition",
        }
        seen_ids: set[str] = set()
        seen_leads: set[str] = set()
        for index, claim in enumerate(claims):
            label = f"claims[{index}]"
            if not isinstance(claim, dict) or set(claim) != claim_fields:
                raise ValueError(f"{label} must contain exactly {sorted(claim_fields)}")
            claim_id = _string(claim.get("id"), label=f"{label}.id", max_chars=32)
            if not re.fullmatch(r"claim-[0-9]{3}", claim_id) or claim_id in seen_ids:
                raise ValueError(f"{label}.id is invalid or duplicated")
            seen_ids.add(claim_id)
            _string(claim.get("title"), label=f"{label}.title")
            lead_id = _string(claim.get("lead_id"), label=f"{label}.lead_id", max_chars=96)
            if lead_id not in lead_ids or lead_id in seen_leads:
                raise ValueError(f"{label}.lead_id is unknown or duplicated")
            seen_leads.add(lead_id)
            refs = _strings(claim.get("question_refs"), label=f"{label}.question_refs")
            required = _strings(claim.get("requires_all"), label=f"{label}.requires_all")
            if not set(refs) <= question_ids or not set(required) <= set(refs):
                raise ValueError(f"{label} has unknown question dependencies")
            if claim.get("impact_class") not in IMPACT_CLASSES:
                raise ValueError(f"{label}.impact_class is unsupported")
            severity = claim.get("claimed_severity")
            if severity not in SEVERITIES:
                raise ValueError(f"{label}.claimed_severity is unsupported")
            gates = claim.get("gates")
            if not isinstance(gates, dict) or set(gates) != set(MANDATORY_GATES):
                raise ValueError(f"{label}.gates must contain exactly {sorted(MANDATORY_GATES)}")
            for name in MANDATORY_GATES:
                _validate_gate(gates[name], label=f"{label}.gates.{name}")
            for evidence_index, evidence in enumerate(gates["mechanism"]["evidence"]):
                _validate_source_observation(
                    evidence, label=f"{label}.gates.mechanism.evidence[{evidence_index}]",
                    source_root=source_root,
                )
            economics = _validate_economics(claim.get("economics"), label=f"{label}.economics")
            target = _validate_target_equivalence(
                claim.get("target_equivalence"), label=f"{label}.target_equivalence",
            )
            if (
                target["production_target"].strip().lower()
                != target["harness_target"].strip().lower()
                and not target["substitutions"]
            ):
                raise ValueError(
                    f"{label} must enumerate substitutions when production and harness targets differ"
                )
            relevant_gap = any(
                item["security_relevant"] and not item["present_in_production"]
                for item in target["substitutions"]
            )
            for substitution_index, substitution in enumerate(target["substitutions"]):
                if substitution["security_relevant"]:
                    _validate_source_observation(
                        substitution["evidence"],
                        label=(
                            f"{label}.target_equivalence.substitutions"
                            f"[{substitution_index}].evidence"
                        ),
                        source_root=source_root,
                    )
            if relevant_gap and gates["target_equivalence"]["status"] != "fail":
                raise ValueError(
                    f"{label} target equivalence must fail for a security-relevant mock-only substitution"
                )
            poc = _validate_poc(claim.get("poc"), label=f"{label}.poc")
            if gates["exploit_poc"]["status"] == "pass" and (
                not poc["command"] or not poc["exploit_test"] or not poc["observed_result"]
            ):
                raise ValueError(f"{label} passing exploit PoC gate needs command, test, and result")
            if gates["negative_control"]["status"] == "pass" and (
                not poc["command"] or not poc["control_test"] or not poc["observed_result"]
            ):
                raise ValueError(f"{label} passing negative control gate needs command, test, and result")
            if (
                gates["exploit_poc"]["status"] == "pass"
                and gates["negative_control"]["status"] == "pass"
                and poc["exploit_test"] == poc["control_test"]
            ):
                raise ValueError(f"{label} passing exploit and control tests must be distinct")
            _validate_fix(claim.get("fix_assessment"), label=f"{label}.fix_assessment")
            if claim["impact_class"] == "theft" and gates["impact"]["status"] == "pass":
                if economics is None:
                    raise ValueError(f"{label} theft impact requires structured economics")
                attacker_net = (
                    _decimal(economics["attacker_asset_delta"], label="attacker_asset_delta")
                    - _decimal(economics["attacker_cost"], label="attacker_cost")
                )
                victim_net = _decimal(economics["victim_asset_delta"], label="victim_asset_delta")
                if (
                    attacker_net <= 0
                    or victim_net >= 0
                    or economics["beneficiary_control"] != "attacker"
                ):
                    raise ValueError(
                        f"{label} theft impact cannot pass without positive attacker net, negative victim net, and attacker beneficiary control"
                    )
            disposition = claim.get("disposition")
            expected = expected_disposition(gates)
            if disposition not in DISPOSITIONS or disposition != expected:
                raise ValueError(f"{label}.disposition must be {expected!r} from its gate statuses")
            if disposition == "eligible_finding":
                missing = [qid for qid in required if question_outcomes.get(qid) != "surviving"]
                if missing:
                    raise ValueError(
                        f"{label} cannot be eligible before every required question survives: "
                        + ", ".join(missing)
                    )
                if not poc["command"] or not poc["exploit_test"] or not poc["control_test"]:
                    raise ValueError(f"{label} eligible finding needs command, exploit test, and control test")
                if poc["exploit_test"] == poc["control_test"]:
                    raise ValueError(f"{label} exploit and control tests must be distinct")
                if mode == "bounty" and severity not in {"critical", "high", "medium", "low"}:
                    raise ValueError(f"{label} eligible bounty finding needs a scoped severity")
            elif severity not in {"informational", "unrated"}:
                raise ValueError(f"{label} non-eligible claim cannot carry bounty severity")
            if mode == "source_audit" and severity != "unrated":
                raise ValueError(f"{label} source-audit claims must remain unrated")
        if seen_leads != lead_ids:
            missing = sorted(lead_ids - seen_leads)
            extra = sorted(seen_leads - lead_ids)
            detail = []
            if missing:
                detail.append("missing " + ", ".join(missing))
            if extra:
                detail.append("unknown " + ", ".join(extra))
            raise ValueError("claim document must cover every lead exactly once: " + "; ".join(detail))
        return document

    @staticmethod
    def verify_execution(document: dict[str, Any], verifier: dict[str, Any]) -> dict[str, Any]:
        raw_tests = verifier.get("poc_tests", {}) if isinstance(verifier, dict) else {}
        tests = raw_tests.get("tests", []) if isinstance(raw_tests, dict) else raw_tests
        tests = tests if isinstance(tests, list) else []

        def passed(test_name: str) -> bool:
            for test in tests:
                if not isinstance(test, dict) or str(test.get("status", "")).lower() != "passed":
                    continue
                observed = str(test.get("test") or test.get("name") or "").strip()
                if observed == test_name or observed.endswith("::" + test_name):
                    return True
            return False

        results = []
        for claim in document.get("claims", []):
            if claim.get("disposition") != "eligible_finding":
                continue
            exploit = str(claim["poc"]["exploit_test"])
            control = str(claim["poc"]["control_test"])
            exploit_passed = passed(exploit)
            control_passed = passed(control)
            results.append({
                "claim_id": str(claim["id"]),
                "exploit_test": exploit,
                "control_test": control,
                "exploit_test_passed": exploit_passed,
                "control_test_passed": control_passed,
                "passed": exploit_passed and control_passed,
            })
        return {
            "schema_version": 1,
            "eligible_claims": len(results),
            "claims": results,
            "all_eligible_passed": all(item["passed"] for item in results),
        }

    @staticmethod
    def validate_judge(judge: dict[str, Any], document: dict[str, Any]) -> dict[str, Any]:
        claims = {str(item["id"]): item for item in document.get("claims", [])}
        reviews = judge.get("candidate_reviews")
        if not isinstance(reviews, list):
            raise ValueError("judge candidate_reviews must be a list")
        seen: set[str] = set()
        accepted: set[str] = set()
        fields = {"claim_id", "gate_results", "verdict", "evidence"}
        for index, review in enumerate(reviews):
            label = f"candidate_reviews[{index}]"
            if not isinstance(review, dict) or set(review) != fields:
                raise ValueError(f"{label} must contain exactly {sorted(fields)}")
            claim_id = str(review.get("claim_id", ""))
            if claim_id not in claims or claim_id in seen:
                raise ValueError(f"{label}.claim_id is unknown or duplicated")
            seen.add(claim_id)
            gate_results = review.get("gate_results")
            if not isinstance(gate_results, dict) or set(gate_results) != set(MANDATORY_GATES):
                raise ValueError(f"{label}.gate_results must cover every mandatory gate")
            if any(status not in GATE_STATUSES for status in gate_results.values()):
                raise ValueError(f"{label}.gate_results contains an unsupported status")
            verdict = review.get("verdict")
            if verdict not in {"accept", "reject", "insufficient_evidence"}:
                raise ValueError(f"{label}.verdict is unsupported")
            _strings(review.get("evidence"), label=f"{label}.evidence")
            if verdict == "accept":
                if claims[claim_id]["disposition"] != "eligible_finding":
                    raise ValueError(f"{label} cannot accept a non-eligible claim")
                if any(status != "pass" for status in gate_results.values()):
                    raise ValueError(f"{label} cannot accept with a non-passing gate")
                accepted.add(claim_id)
        if seen != set(claims):
            raise ValueError("judge must review every typed claim exactly once")
        declared = set(_strings(
            judge.get("accepted_candidates"), label="accepted_candidates", allow_empty=True,
        ))
        if declared != accepted:
            raise ValueError("judge accepted_candidates must equal accepted candidate_reviews")
        verdict = judge.get("verdict")
        if accepted and verdict != "accept_for_human_review":
            raise ValueError("judge with accepted claims must return accept_for_human_review")
        if not accepted and verdict == "accept_for_human_review":
            raise ValueError("judge cannot accept when no claim passed every gate")
        return judge

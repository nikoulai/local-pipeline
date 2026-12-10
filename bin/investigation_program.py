#!/usr/bin/env python3
"""Deterministic early investigation policy for source-backed worker candidates.

This module deliberately does not decide whether a vulnerability is valid.  It turns
typed worker receipts into one of four bounded controller actions: stop, investigate,
handoff, or defer.  ClaimProgram and the offline verifier remain authoritative.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any


VIABILITY_GATES: tuple[str, ...] = (
    "attacker_control",
    "production_reachability",
    "target_equivalence",
    "impact",
    "economics",
    "scope",
    "non_intended_behavior",
)

GATE_STATUSES = {"pass", "fail", "unknown", "not_applicable"}

_GATE_EXPERIMENTS: dict[str, tuple[str, tuple[str, ...]]] = {
    "attacker_control": (
        "Trace a real external caller with only the lane's stated capabilities to the cited sink. "
        "Run or derive a negative control that requires the stronger role the attacker lacks.",
        (
            "source trace from attacker-controlled entry to the sink",
            "negative control demonstrating the stronger-role boundary",
        ),
    ),
    "production_reachability": (
        "Trace registration, configuration, deployment, and feature gates that make this exact "
        "source path reachable in the production target. Preserve unknown when no owned artifact proves it.",
        (
            "owned deployment/configuration/registration receipt",
            "source trace connecting that receipt to the mapped path",
        ),
    ),
    "target_equivalence": (
        "Compare the real target's types, wrappers, configuration, and trust roles with every harness or "
        "assumed substitute. Name each substitution and test the first semantic difference.",
        (
            "exact production-to-harness equivalence map",
            "control exercising the first material semantic difference",
        ),
    ),
    "impact": (
        "Trace the complete state, value, authority, validity, or agreement delta across the interaction. "
        "Measure the protected party's loss or violated postcondition, not only a local mismatch.",
        (
            "before/after protected-state or authority receipt",
            "non-exploit control preserving the claimed postcondition",
        ),
    ),
    "economics": (
        "Account for attacker inputs, victim loss, fees, recoveries, and repeated-cycle limits. Mark this "
        "gate not_applicable only for a genuinely non-economic impact.",
        (
            "conservation equation for attacker, victim, and fee sinks",
            "bounded repeated-cycle or break-even analysis",
        ),
    ),
    "scope": (
        "Bind the exact deployed asset and claimed impact to an immutable official scope artifact. "
        "Do not infer scope from repository presence or model agreement.",
        (
            "official scope artifact identifying the asset",
            "official eligible-impact mapping",
        ),
    ),
    "non_intended_behavior": (
        "Use bounded source history, blame/diff, tests, specification, and comments to distinguish a defect "
        "from an intended lifecycle or trusted-configuration contract. Preserve conflicts as unknown.",
        (
            "primary design or history evidence",
            "regression/control distinguishing intended from defective behavior",
        ),
    ),
}

_MECHANISM_EXPERIMENT = (
    "Re-open every mapped enforcement point in the normalized source receipt. Determine whether the exact "
    "required check or a source-proven equivalent relation exists, and perform one concrete falsification.",
    (
        "all mapped enforcement-point source receipts",
        "source-backed falsification or a surviving candidate",
    ),
)


def _text(value: Any, *, label: str, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or (not allow_empty and not value.strip()):
        raise ValueError(f"{label} must be a non-empty string")
    if len(value) > 500:
        raise ValueError(f"{label} exceeds 500 characters")
    return value.strip()


def _text_list(value: Any, *, label: str, allow_empty: bool = True) -> list[str]:
    if not isinstance(value, list):
        raise ValueError(f"{label} must be a list")
    result = [_text(item, label=f"{label}[]") for item in value]
    if not allow_empty and not result:
        raise ValueError(f"{label} must be non-empty")
    return result


class InvestigationProgram:
    """Own early candidate viability, bounded continuation, and decision receipts."""

    @staticmethod
    def worker_contract() -> str:
        """Return the model-facing contract enforced by :meth:`validate_result`."""
        return """For every surviving source mechanism, emit exactly one candidate and assess all
seven early viability gates: attacker_control, production_reachability,
target_equivalence, impact, economics, scope, and non_intended_behavior. Each gate is
exactly {"status":"pass|fail|unknown|not_applicable","reason":"...","evidence":["..."]}.
Only economics may be not_applicable. Pass and fail require concrete evidence; never
convert unseen deployment, scope, history, target, impact, or economics into a pass.
Any failed gate makes status rejected. With no failure but any unknown, status is lead
or needs_live. Only fully resolved pass/not_applicable gates allow status candidate.
These are early search-control receipts, not proof: ClaimProgram and the offline
verifier re-derive every gate and model agreement cannot promote a claim."""

    @staticmethod
    def migrate_legacy_result(result: dict[str, Any]) -> dict[str, Any]:
        """Conservatively type a pre-InvestigationProgram checkpoint.

        Migration never manufactures a passing gate.  A previously active surviving
        candidate becomes needs_live with every viability gate unknown.
        """
        if not isinstance(result, dict):
            raise ValueError("legacy worker result must be an object")
        migrated = deepcopy(result)
        outcomes = {
            str(item.get("question_id")): item.get("outcome")
            for item in migrated.get("question_receipts", [])
            if isinstance(item, dict)
        }
        surviving_candidates = []
        for candidate in migrated.get("candidates", []):
            if not isinstance(candidate, dict) or "viability" in candidate:
                if isinstance(candidate, dict) and outcomes.get(
                    str(candidate.get("question_id"))
                ) == "surviving":
                    surviving_candidates.append(candidate)
                continue
            if outcomes.get(str(candidate.get("question_id"))) != "surviving":
                continue
            candidate["viability"] = {
                gate: {
                    "status": "unknown",
                    "reason": "Legacy worker result did not assess this early viability gate.",
                    "evidence": [],
                }
                for gate in VIABILITY_GATES
            }
            candidate["status"] = "needs_live"
            surviving_candidates.append(candidate)
        migrated["candidates"] = surviving_candidates
        return migrated

    @staticmethod
    def validate_result(*, result: dict[str, Any], question_ids: set[str]) -> dict[str, Any]:
        """Validate candidate viability without treating it as finding evidence."""
        if not isinstance(result, dict):
            raise ValueError("worker result must be an object")
        receipts = result.get("question_receipts")
        candidates = result.get("candidates")
        if not isinstance(receipts, list) or not isinstance(candidates, list):
            raise ValueError("worker result requires question_receipts and candidates lists")
        outcomes: dict[str, str] = {}
        for index, receipt in enumerate(receipts):
            label = f"question_receipts[{index}]"
            if not isinstance(receipt, dict):
                raise ValueError(f"{label} must be an object")
            question_id = str(receipt.get("question_id", ""))
            if question_id not in question_ids or question_id in outcomes:
                raise ValueError(f"{label}.question_id is unselected or duplicated")
            outcome = receipt.get("outcome")
            if outcome not in {"falsified", "surviving", "blocked"}:
                raise ValueError(f"{label}.outcome is unsupported")
            _text(receipt.get("mechanism_id"), label=f"{label}.mechanism_id")
            locations = receipt.get("source_locations")
            if not isinstance(locations, list) or not locations:
                raise ValueError(f"{label}.source_locations must be non-empty")
            outcomes[question_id] = str(outcome)
        if set(outcomes) != question_ids:
            raise ValueError("worker result must contain one receipt per selected question")
        surviving = {qid for qid in question_ids if outcomes.get(qid) == "surviving"}
        seen_surviving: set[str] = set()
        for index, candidate in enumerate(candidates):
            label = f"candidates[{index}]"
            if not isinstance(candidate, dict):
                raise ValueError(f"{label} must be an object")
            question_id = str(candidate.get("question_id", ""))
            if question_id not in question_ids:
                raise ValueError(f"{label}.question_id is not selected")
            if question_id not in surviving:
                raise ValueError(
                    f"{label} may only describe a surviving source mechanism; use rejected_paths otherwise"
                )
            if question_id in seen_surviving:
                raise ValueError("every surviving question must have exactly one candidate")
            seen_surviving.add(question_id)
            viability = candidate.get("viability")
            if not isinstance(viability, dict) or set(viability) != set(VIABILITY_GATES):
                raise ValueError(
                    f"{label}.viability must contain exactly {list(VIABILITY_GATES)}"
                )
            statuses: dict[str, str] = {}
            for gate in VIABILITY_GATES:
                gate_value = viability[gate]
                gate_label = f"{label}.viability.{gate}"
                if not isinstance(gate_value, dict) or set(gate_value) != {
                    "status", "reason", "evidence"
                }:
                    raise ValueError(
                        f"{gate_label} must contain exactly status, reason, and evidence"
                    )
                status = gate_value.get("status")
                if status not in GATE_STATUSES:
                    raise ValueError(f"{gate_label}.status is unsupported")
                if status == "not_applicable" and gate != "economics":
                    raise ValueError(f"{gate_label} cannot be not_applicable")
                gate_value["reason"] = _text(gate_value.get("reason"), label=f"{gate_label}.reason")
                gate_value["evidence"] = _text_list(
                    gate_value.get("evidence"), label=f"{gate_label}.evidence"
                )
                if status in {"pass", "fail"} and not gate_value["evidence"]:
                    raise ValueError(f"{gate_label}.status={status} requires evidence")
                statuses[gate] = status
            candidate_status = candidate.get("status")
            failed = [gate for gate, status in statuses.items() if status == "fail"]
            unknown = [gate for gate, status in statuses.items() if status == "unknown"]
            if failed and candidate_status != "rejected":
                raise ValueError(f"{label} with a failed viability gate must be rejected")
            if not failed and unknown and candidate_status not in {"lead", "needs_live"}:
                raise ValueError(f"{label} with unknown viability gates must be lead or needs_live")
            if not failed and not unknown and candidate_status != "candidate":
                raise ValueError(f"{label} with resolved viability gates must be candidate")
        if seen_surviving != surviving:
            missing = sorted(surviving - seen_surviving)
            raise ValueError(
                "every surviving question must have exactly one candidate: " + ", ".join(missing)
            )
        return result

    @staticmethod
    def advance(*, passes: list[dict[str, Any]], question_ids: set[str],
                max_followups: int, prior_decisions: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        """Choose the next bounded action from normalized receipts and gate states."""
        if not passes:
            raise ValueError("investigation history must contain at least one worker pass")
        if not isinstance(max_followups, int) or max_followups < 0:
            raise ValueError("max_followups must be a non-negative integer")
        for result in passes:
            InvestigationProgram.validate_result(result=result, question_ids=question_ids)
        followups_used = len(passes) - 1
        if followups_used > max_followups:
            raise ValueError("investigation history exceeds the configured follow-up budget")
        remaining = max_followups - followups_used
        previous = prior_decisions or []
        attempted = {
            (str(item.get("question_id")), str(item.get("gate")))
            for decision in previous if isinstance(decision, dict)
            for item in decision.get("experiments", []) if isinstance(item, dict)
        }

        latest_receipts: dict[str, dict[str, Any]] = {}
        latest_candidates: dict[str, dict[str, Any]] = {}
        for result in passes:
            for receipt in result["question_receipts"]:
                latest_receipts[str(receipt["question_id"])] = receipt
            for candidate in result["candidates"]:
                latest_candidates[str(candidate["question_id"])] = candidate

        experiments: list[dict[str, Any]] = []
        rejected: list[dict[str, Any]] = []
        ready: list[str] = []
        unknown_gates: list[dict[str, Any]] = []
        blocked: list[str] = []
        falsified: list[str] = []
        for question_id in sorted(question_ids):
            receipt = latest_receipts[question_id]
            outcome = str(receipt["outcome"])
            if outcome == "falsified":
                falsified.append(question_id)
                continue
            source_receipts = [
                f"{item['path']}:{item['symbol']}:{item['lines']}"
                for item in receipt.get("source_locations", [])
            ]
            mechanism_id = str(receipt.get("mechanism_id", ""))
            if outcome == "blocked":
                blocked.append(question_id)
                if remaining and (question_id, "mechanism") not in attempted:
                    instruction, required = _MECHANISM_EXPERIMENT
                    experiments.append({
                        "question_id": question_id,
                        "mechanism_id": mechanism_id,
                        "gate": "mechanism",
                        "source_receipts": source_receipts,
                        "instruction": instruction,
                        "required_evidence": list(required),
                    })
                continue
            candidate = latest_candidates[question_id]
            statuses = {
                gate: str(candidate["viability"][gate]["status"])
                for gate in VIABILITY_GATES
            }
            failed = [gate for gate in VIABILITY_GATES if statuses[gate] == "fail"]
            unknown = [gate for gate in VIABILITY_GATES if statuses[gate] == "unknown"]
            if failed:
                rejected.append({"question_id": question_id, "failed_gates": failed})
                continue
            if not unknown:
                ready.append(question_id)
                continue
            unknown_gates.append({"question_id": question_id, "gates": unknown})
            next_gate = next(
                (gate for gate in unknown if (question_id, gate) not in attempted), None
            )
            if remaining and next_gate is not None:
                instruction, required = _GATE_EXPERIMENTS[next_gate]
                experiments.append({
                    "question_id": question_id,
                    "mechanism_id": mechanism_id,
                    "gate": next_gate,
                    "source_receipts": source_receipts,
                    "instruction": instruction,
                    "required_evidence": list(required),
                })

        if experiments:
            action = "investigate"
            reason = (
                f"{len(experiments)} source-backed candidate uncertainties have untried "
                f"bounded experiments; {remaining} follow-up slot(s) remain."
            )
        elif unknown_gates or blocked:
            action = "defer"
            reason = (
                "Unresolved viability or mechanism questions remain, but the bounded budget is "
                "exhausted or each remaining uncertainty already received its directed experiment."
            )
        elif ready:
            action = "handoff"
            reason = "All surviving non-rejected candidates have resolved early viability gates."
        else:
            action = "stop"
            reason = "Every selected question was source-falsified or rejected by an early viability gate."

        return {
            "schema_version": 1,
            "action": action,
            "reason": reason,
            "followups_used": followups_used,
            "followups_remaining": remaining,
            "experiments": experiments,
            "rejected_candidates": rejected,
            "ready_candidates": ready,
            "unknown_gates": unknown_gates,
            "blocked_questions": blocked,
            "falsified_questions": falsified,
        }

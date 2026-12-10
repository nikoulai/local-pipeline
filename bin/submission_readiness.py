"""Fail-closed publication gates for bounty submissions.

ClaimProgram establishes that a source finding is eligible for human review.  This
module deliberately applies a stronger contract before anybody can call that claim
ready to submit or recommend paying a submission fee.
"""

from __future__ import annotations

import datetime as dt
from decimal import Decimal, InvalidOperation
import re
from typing import Any


GATE_STATUSES = frozenset({"pass", "fail", "unknown"})
POLICY_CATEGORIES = frozenset({
    "official_impact",
    "intended_behavior",
    "trust_assumptions",
    "out_of_scope",
})
NOVELTY_CATEGORIES = frozenset({
    "official_known_issues",
    "repository_comments",
    "public_issues_prs",
    "public_audits",
    "local_findings",
    "external_prior_art",
    "private_competition_reports",
})
REQUIRED_PUBLIC_NOVELTY_CATEGORIES = NOVELTY_CATEGORIES - {"private_competition_reports"}
SOURCE_HISTORY_CONCLUSIONS = frozenset({
    "regression", "intended", "no_relevant_change", "no_prior_history", "ambiguous",
})
_SOURCE_CITATION = re.compile(
    r"(?:^|\s)(?P<path>[A-Za-z0-9_.@/+\-]+):[0-9]+(?:-[0-9]+)?(?:\s|$)"
)


def _string(value: Any, *, label: str, allow_empty: bool = False,
            max_chars: int = 4_000) -> str:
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
        qualifier = "a" if allow_empty else "a non-empty"
        raise ValueError(f"{label} must be {qualifier} string list")
    result = [_string(item, label=f"{label}[{index}]") for index, item in enumerate(value)]
    if len(result) != len(set(result)):
        raise ValueError(f"{label} must not contain duplicates")
    return result


def _gate_fields(value: Any, *, label: str, extra: set[str]) -> dict[str, Any]:
    fields = {"status", "reason", "evidence"} | extra
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError(f"{label} must contain exactly {sorted(fields)}")
    if value.get("status") not in GATE_STATUSES:
        raise ValueError(f"{label}.status is unsupported")
    _string(value.get("reason"), label=f"{label}.reason")
    evidence = _strings(
        value.get("evidence"), label=f"{label}.evidence",
        allow_empty=value.get("status") == "unknown",
    )
    if value.get("status") in {"pass", "fail"} and not evidence:
        raise ValueError(f"{label}.evidence is required for {value.get('status')}")
    return value


def _decimal(value: Any, *, label: str) -> Decimal:
    raw = _string(value, label=label, max_chars=120)
    try:
        parsed = Decimal(raw)
    except InvalidOperation as exc:
        raise ValueError(f"{label} must be a finite decimal string") from exc
    if not parsed.is_finite() or parsed < 0:
        raise ValueError(f"{label} must be a nonnegative finite decimal string")
    return parsed


def _timestamp(value: Any, *, label: str) -> str:
    raw = _string(value, label=label, max_chars=100)
    try:
        parsed = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{label} must be an RFC3339 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{label} must include a timezone")
    return raw


def _validate_integrated_poc(value: Any, *, label: str) -> dict[str, Any]:
    extra = {
        "command", "exploit_test", "control_test", "observed_result",
        "production_configuration", "production_components", "same_execution_flow",
        "security_relevant_mocks", "bypassed_causal_steps",
    }
    gate = _gate_fields(value, label=label, extra=extra)
    for field in (
        "command", "exploit_test", "control_test", "observed_result",
        "production_configuration",
    ):
        _string(gate.get(field), label=f"{label}.{field}", allow_empty=gate["status"] != "pass")
    components = _strings(
        gate.get("production_components"), label=f"{label}.production_components",
        allow_empty=gate["status"] != "pass",
    )
    mocks = _strings(
        gate.get("security_relevant_mocks"), label=f"{label}.security_relevant_mocks",
        allow_empty=True,
    )
    bypasses = _strings(
        gate.get("bypassed_causal_steps"), label=f"{label}.bypassed_causal_steps",
        allow_empty=True,
    )
    if not isinstance(gate.get("same_execution_flow"), bool):
        raise ValueError(f"{label}.same_execution_flow must be boolean")
    if gate["status"] == "pass":
        if not components:
            raise ValueError(f"{label} pass requires production components")
        if not gate["same_execution_flow"]:
            raise ValueError(f"{label} cannot pass with split proof flows")
        if mocks:
            raise ValueError(f"{label} cannot pass with security-relevant mocks")
        if bypasses:
            raise ValueError(f"{label} cannot pass with bypassed causal steps")
        if gate["exploit_test"] == gate["control_test"]:
            raise ValueError(f"{label} pass requires distinct exploit and control tests")
    return gate


def _validate_impact(value: Any, *, label: str) -> dict[str, Any]:
    extra = {
        "victim", "concrete_harm", "quantification", "program_impact",
        "why_not_intended", "policy_checks",
    }
    gate = _gate_fields(value, label=label, extra=extra)
    for field in (
        "victim", "concrete_harm", "quantification", "program_impact", "why_not_intended",
    ):
        _string(gate.get(field), label=f"{label}.{field}", allow_empty=gate["status"] != "pass")
    checks = gate.get("policy_checks")
    if not isinstance(checks, list):
        raise ValueError(f"{label}.policy_checks must be a list")
    seen: set[str] = set()
    blocking = False
    fields = {"category", "source", "clause", "assessment", "blocking"}
    for index, check in enumerate(checks):
        item_label = f"{label}.policy_checks[{index}]"
        if not isinstance(check, dict) or set(check) != fields:
            raise ValueError(f"{item_label} must contain exactly {sorted(fields)}")
        category = check.get("category")
        if category not in POLICY_CATEGORIES or category in seen:
            raise ValueError(f"{item_label}.category is unsupported or duplicated")
        seen.add(str(category))
        _string(check.get("source"), label=f"{item_label}.source")
        _string(check.get("clause"), label=f"{item_label}.clause")
        _string(check.get("assessment"), label=f"{item_label}.assessment")
        if not isinstance(check.get("blocking"), bool):
            raise ValueError(f"{item_label}.blocking must be boolean")
        blocking |= bool(check["blocking"])
    if gate["status"] == "pass":
        missing = sorted(POLICY_CATEGORIES - seen)
        if missing:
            raise ValueError(f"{label} pass is missing policy categories: {', '.join(missing)}")
        if blocking:
            raise ValueError(f"{label} cannot pass while a program-policy check is blocking")
    return gate


def _validate_novelty(value: Any, *, label: str) -> dict[str, Any]:
    extra = {
        "root_cause", "checked_at", "queries", "sources", "matches",
        "private_duplicate_risk_acknowledged",
    }
    gate = _gate_fields(value, label=label, extra=extra)
    _string(gate.get("root_cause"), label=f"{label}.root_cause")
    _timestamp(gate.get("checked_at"), label=f"{label}.checked_at")
    _strings(gate.get("queries"), label=f"{label}.queries")
    sources = gate.get("sources")
    if not isinstance(sources, list):
        raise ValueError(f"{label}.sources must be a list")
    seen: set[str] = set()
    source_fields = {"category", "locator", "status", "result"}
    for index, source in enumerate(sources):
        item_label = f"{label}.sources[{index}]"
        if not isinstance(source, dict) or set(source) != source_fields:
            raise ValueError(f"{item_label} must contain exactly {sorted(source_fields)}")
        category = source.get("category")
        if category not in NOVELTY_CATEGORIES or category in seen:
            raise ValueError(f"{item_label}.category is unsupported or duplicated")
        seen.add(str(category))
        _string(source.get("locator"), label=f"{item_label}.locator")
        if source.get("status") not in {"checked", "unavailable"}:
            raise ValueError(f"{item_label}.status is unsupported")
        _string(source.get("result"), label=f"{item_label}.result")
    matches = gate.get("matches")
    if not isinstance(matches, list):
        raise ValueError(f"{label}.matches must be a list")
    match_fields = {"locator", "relationship", "reason", "evidence"}
    blocking_match = False
    for index, match in enumerate(matches):
        item_label = f"{label}.matches[{index}]"
        if not isinstance(match, dict) or set(match) != match_fields:
            raise ValueError(f"{item_label} must contain exactly {sorted(match_fields)}")
        _string(match.get("locator"), label=f"{item_label}.locator")
        if match.get("relationship") not in {
            "duplicate", "known_issue", "related_not_duplicate", "not_related",
        }:
            raise ValueError(f"{item_label}.relationship is unsupported")
        _string(match.get("reason"), label=f"{item_label}.reason")
        _strings(match.get("evidence"), label=f"{item_label}.evidence")
        blocking_match |= match["relationship"] in {"duplicate", "known_issue"}
    if not isinstance(gate.get("private_duplicate_risk_acknowledged"), bool):
        raise ValueError(f"{label}.private_duplicate_risk_acknowledged must be boolean")
    if gate["status"] == "pass":
        missing = sorted(NOVELTY_CATEGORIES - seen)
        if missing:
            raise ValueError(f"{label} pass is missing novelty sources: {', '.join(missing)}")
        unavailable = sorted(
            source["category"] for source in sources
            if source["category"] in REQUIRED_PUBLIC_NOVELTY_CATEGORIES
            and source["status"] != "checked"
        )
        if unavailable:
            raise ValueError(f"{label} pass has unchecked public sources: {', '.join(unavailable)}")
        if blocking_match:
            raise ValueError(f"{label} cannot pass with a duplicate or known-issue match")
        if not gate["private_duplicate_risk_acknowledged"]:
            raise ValueError(f"{label} pass must acknowledge unobservable private duplicate risk")
    return gate


def _validate_source_history(value: Any, *, label: str) -> dict[str, Any]:
    """Require bounded local Git evidence before intended-design promotion."""
    extra = {"paths", "commands", "commits", "observations", "conclusion"}
    gate = _gate_fields(value, label=label, extra=extra)
    paths = _strings(gate.get("paths"), label=f"{label}.paths")
    for index, path in enumerate(paths):
        candidate = path.replace("\\", "/")
        if candidate.startswith("/") or ".." in candidate.split("/"):
            raise ValueError(f"{label}.paths[{index}] must be repository-relative")
    commands = _strings(gate.get("commands"), label=f"{label}.commands")
    if any(not command.startswith("git ") for command in commands):
        raise ValueError(f"{label}.commands may contain only explicit git commands")
    commits = _strings(gate.get("commits"), label=f"{label}.commits")
    if any(re.fullmatch(r"[0-9a-f]{40}", commit) is None for commit in commits):
        raise ValueError(f"{label}.commits must contain full lowercase Git commit IDs")
    observations = gate.get("observations")
    if not isinstance(observations, list):
        raise ValueError(f"{label}.observations must be a list")
    observation_fields = {
        "path", "symbol", "commit", "change", "intended_behavior_assessment",
    }
    assessments = {
        "regression_evidence", "intended_behavior_evidence", "neutral", "ambiguous",
    }
    for index, observation in enumerate(observations):
        item_label = f"{label}.observations[{index}]"
        if not isinstance(observation, dict) or set(observation) != observation_fields:
            raise ValueError(f"{item_label} must contain exactly {sorted(observation_fields)}")
        if observation.get("path") not in paths:
            raise ValueError(f"{item_label}.path is outside the reviewed history paths")
        if observation.get("commit") not in commits:
            raise ValueError(f"{item_label}.commit is outside the reviewed commits")
        _string(observation.get("symbol"), label=f"{item_label}.symbol")
        _string(observation.get("change"), label=f"{item_label}.change")
        if observation.get("intended_behavior_assessment") not in assessments:
            raise ValueError(f"{item_label}.intended_behavior_assessment is unsupported")
    conclusion = gate.get("conclusion")
    if conclusion not in SOURCE_HISTORY_CONCLUSIONS:
        raise ValueError(f"{label}.conclusion is unsupported")
    expected_status = {
        "regression": "pass",
        "no_relevant_change": "pass",
        "no_prior_history": "pass",
        "intended": "fail",
        "ambiguous": "unknown",
    }[str(conclusion)]
    if gate["status"] != expected_status:
        raise ValueError(
            f"{label}.status must be {expected_status} for conclusion {conclusion}"
        )
    if gate["status"] == "pass":
        has_log = any(re.search(r"\bgit (?:[^\n]* )?(?:log|rev-list)\b", command) for command in commands)
        has_change_view = any(
            re.search(r"\bgit (?:[^\n]* )?(?:blame|diff|show)\b", command)
            for command in commands
        )
        if not has_log:
            raise ValueError(f"{label} pass requires a bounded git log or rev-list command")
        if conclusion != "no_prior_history" and not has_change_view:
            raise ValueError(f"{label} pass requires git blame, diff, or show evidence")
        if conclusion != "no_prior_history" and len(commits) < 2:
            raise ValueError(f"{label} pass requires at least two reviewed commits")
        if not observations:
            raise ValueError(f"{label} pass requires source-history observations")
        if conclusion == "regression" and not any(
            item["intended_behavior_assessment"] == "regression_evidence"
            for item in observations
        ):
            raise ValueError(f"{label} regression conclusion lacks regression evidence")
    return gate


def _claim_source_paths(claim: dict[str, Any]) -> set[str]:
    """Extract source paths already bound to the typed mechanism/equivalence gates."""
    evidence: list[str] = []
    gates = claim.get("gates")
    if isinstance(gates, dict):
        mechanism = gates.get("mechanism")
        if isinstance(mechanism, dict) and isinstance(mechanism.get("evidence"), list):
            evidence.extend(str(item) for item in mechanism["evidence"])
    target = claim.get("target_equivalence")
    if isinstance(target, dict) and isinstance(target.get("substitutions"), list):
        for substitution in target["substitutions"]:
            if isinstance(substitution, dict) and substitution.get("security_relevant") is True:
                evidence.append(str(substitution.get("evidence") or ""))
    return {
        match.group("path")
        for item in evidence
        for match in _SOURCE_CITATION.finditer(item)
    }


def _validate_adversarial_review(value: Any, *, label: str) -> dict[str, Any]:
    extra = {"reviewer", "independent", "objections"}
    gate = _gate_fields(value, label=label, extra=extra)
    _string(gate.get("reviewer"), label=f"{label}.reviewer")
    if not isinstance(gate.get("independent"), bool):
        raise ValueError(f"{label}.independent must be boolean")
    objections = gate.get("objections")
    if not isinstance(objections, list):
        raise ValueError(f"{label}.objections must be a list")
    fields = {"objection", "resolution", "resolved", "evidence"}
    unresolved = False
    for index, objection in enumerate(objections):
        item_label = f"{label}.objections[{index}]"
        if not isinstance(objection, dict) or set(objection) != fields:
            raise ValueError(f"{item_label} must contain exactly {sorted(fields)}")
        _string(objection.get("objection"), label=f"{item_label}.objection")
        _string(objection.get("resolution"), label=f"{item_label}.resolution")
        if not isinstance(objection.get("resolved"), bool):
            raise ValueError(f"{item_label}.resolved must be boolean")
        _strings(objection.get("evidence"), label=f"{item_label}.evidence")
        unresolved |= not objection["resolved"]
    if gate["status"] == "pass":
        if not gate["independent"]:
            raise ValueError(f"{label} pass requires an independent reviewer")
        if not objections:
            raise ValueError(f"{label} pass requires at least one attempted refutation")
        if unresolved:
            raise ValueError(f"{label} cannot pass with an unresolved objection")
    return gate


def _validate_cost(value: Any, *, label: str) -> tuple[Decimal, bool]:
    fields = {"amount_usd", "user_approved"}
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError(f"{label} must contain exactly {sorted(fields)}")
    amount = _decimal(value.get("amount_usd"), label=f"{label}.amount_usd")
    approved = value.get("user_approved")
    if not isinstance(approved, bool):
        raise ValueError(f"{label}.user_approved must be boolean")
    return amount, approved


def _judge_accepts(judge: Any, claim_id: str) -> bool:
    if not isinstance(judge, dict) or judge.get("verdict") != "accept_for_human_review":
        return False
    return any(
        isinstance(review, dict)
        and review.get("claim_id") == claim_id
        and review.get("verdict") == "accept"
        and all(status == "pass" for status in review.get("gate_results", {}).values())
        for review in judge.get("candidate_reviews", [])
    )


def _execution_passes(verifier: Any, claim_id: str) -> bool:
    execution = verifier.get("claim_execution") if isinstance(verifier, dict) else None
    if not isinstance(execution, dict):
        return False
    return any(
        isinstance(item, dict)
        and item.get("claim_id") == claim_id
        and item.get("exploit_test_passed") is True
        and item.get("control_test_passed") is True
        and item.get("passed") is True
        for item in execution.get("claims", [])
    )


def _prior_art_assessment(prior_art: Any, claim_id: str) -> str | None:
    if not isinstance(prior_art, dict) or prior_art.get("status") != "completed":
        return None
    matches = [
        item for item in prior_art.get("candidate_matches", [])
        if isinstance(item, dict) and item.get("claim_id") == claim_id
    ]
    if len(matches) != 1:
        return None
    assessment = matches[0].get("assessment")
    return str(assessment) if assessment in {
        "likely_related", "weakly_related", "no_close_match",
    } else None


class SubmissionReadiness:
    """Validate a post-judging submission review and derive per-claim readiness."""

    @staticmethod
    def evaluate(
        review: dict[str, Any] | None,
        *,
        claims_document: dict[str, Any],
        verifier: dict[str, Any],
        judge_a: dict[str, Any],
        judge_b: dict[str, Any],
        prior_art: dict[str, Any],
    ) -> dict[str, Any]:
        eligible = {
            str(claim["id"]): claim
            for claim in claims_document.get("claims", [])
            if isinstance(claim, dict) and claim.get("disposition") == "eligible_finding"
        }
        review_claims: dict[str, dict[str, Any]] = {}
        top_error = ""
        if review is None:
            top_error = "post-judging SUBMISSION_REVIEW.json was not supplied"
        else:
            top_fields = {"schema_version", "claims"}
            if not isinstance(review, dict) or set(review) != top_fields:
                raise ValueError(f"submission review must contain exactly {sorted(top_fields)}")
            if review.get("schema_version") != 1:
                raise ValueError("submission review schema_version must be 1")
            raw_claims = review.get("claims")
            if not isinstance(raw_claims, list):
                raise ValueError("submission review claims must be a list")
            fields = {
                "claim_id", "integrated_real_system_poc", "non_intended_impact",
                "duplicate_known_issue_check", "source_history_review",
                "adversarial_review", "submission_cost",
            }
            for index, item in enumerate(raw_claims):
                label = f"claims[{index}]"
                if not isinstance(item, dict) or set(item) != fields:
                    raise ValueError(f"{label} must contain exactly {sorted(fields)}")
                claim_id = _string(item.get("claim_id"), label=f"{label}.claim_id", max_chars=32)
                if claim_id not in eligible or claim_id in review_claims:
                    raise ValueError(f"{label}.claim_id is unknown, non-eligible, or duplicated")
                _validate_integrated_poc(
                    item["integrated_real_system_poc"],
                    label=f"{label}.integrated_real_system_poc",
                )
                _validate_impact(
                    item["non_intended_impact"], label=f"{label}.non_intended_impact",
                )
                _validate_novelty(
                    item["duplicate_known_issue_check"],
                    label=f"{label}.duplicate_known_issue_check",
                )
                history = _validate_source_history(
                    item["source_history_review"],
                    label=f"{label}.source_history_review",
                )
                required_history_paths = _claim_source_paths(eligible[claim_id])
                missing_history_paths = sorted(
                    required_history_paths - set(history["paths"])
                )
                if missing_history_paths:
                    raise ValueError(
                        f"{label}.source_history_review.paths omits claim source paths: "
                        + ", ".join(missing_history_paths)
                    )
                _validate_adversarial_review(
                    item["adversarial_review"], label=f"{label}.adversarial_review",
                )
                _validate_cost(item["submission_cost"], label=f"{label}.submission_cost")
                review_claims[claim_id] = item

        results: list[dict[str, Any]] = []
        for claim_id, claim in eligible.items():
            blockers: list[str] = []
            item = review_claims.get(claim_id)
            if item is None:
                blockers.append(top_error or "claim has no post-judging submission review")
            if not _execution_passes(verifier, claim_id):
                blockers.append("offline verifier did not bind passing exploit and control tests")
            if not _judge_accepts(judge_a, claim_id):
                blockers.append("Judge A did not accept every preliminary claim gate")
            if not _judge_accepts(judge_b, claim_id):
                blockers.append("Judge B did not accept every preliminary claim gate")
            prior_assessment = _prior_art_assessment(prior_art, claim_id)
            if prior_assessment is None:
                blockers.append("post-judging prior-art search is missing or ambiguous")
            gate_statuses: dict[str, str] = {}
            if item is not None:
                integrated = item["integrated_real_system_poc"]
                impact = item["non_intended_impact"]
                novelty = item["duplicate_known_issue_check"]
                history = item["source_history_review"]
                adversarial = item["adversarial_review"]
                gate_statuses = {
                    "integrated_real_system_poc": str(integrated["status"]),
                    "non_intended_impact": str(impact["status"]),
                    "duplicate_known_issue_check": str(novelty["status"]),
                    "source_history_review": str(history["status"]),
                    "adversarial_review": str(adversarial["status"]),
                }
                for name, status in gate_statuses.items():
                    if status != "pass":
                        blockers.append(f"{name} is {status}")
                if prior_assessment in {"likely_related", "weakly_related"}:
                    reviewed_matches = novelty.get("matches", [])
                    if not reviewed_matches or any(
                        match.get("relationship") in {"duplicate", "known_issue"}
                        for match in reviewed_matches
                    ):
                        blockers.append(
                            "post-judging prior-art match was not resolved as non-duplicate"
                        )
                poc = claim.get("poc", {})
                if (
                    integrated["command"] != poc.get("command")
                    or integrated["exploit_test"] != poc.get("exploit_test")
                    or integrated["control_test"] != poc.get("control_test")
                    or integrated["observed_result"] != poc.get("observed_result")
                ):
                    blockers.append("integrated PoC review does not bind the typed claim's exact execution")
                amount, approved = _validate_cost(
                    item["submission_cost"], label=f"{claim_id}.submission_cost",
                )
                if amount > 0 and not approved:
                    blockers.append(f"the ${amount} submission cost lacks explicit user approval")
            results.append({
                "claim_id": claim_id,
                "title": str(claim.get("title", "")),
                "verdict": "ready" if not blockers else "blocked",
                "gates": gate_statuses,
                "blockers": blockers,
            })

        ready_claims = [item["claim_id"] for item in results if item["verdict"] == "ready"]
        if not eligible:
            overall_blockers = ["no eligible finding exists"]
        else:
            overall_blockers = []
        return {
            "schema_version": 1,
            "verdict": "ready" if ready_claims else "blocked",
            "ready_claims": ready_claims,
            "overall_blockers": overall_blockers,
            "claims": results,
            "rule": (
                "A claim is ready only after one integrated production-path PoC, a concrete "
                "non-intended in-scope impact, completed duplicate/known-issue research, a "
                "bounded local source-history review, an independent adversarial review, both "
                "preliminary judges, clear prior art, and explicit approval for any submission "
                "cost all pass. Unknown fails closed."
            ),
        }

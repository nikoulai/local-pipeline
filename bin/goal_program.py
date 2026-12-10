"""Typed generation, validation, scheduling, and outcome records for goals."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Any, Callable

from hunt_goals import (
    compile_goal_prompt,
    goal_architect_prompt,
    goal_architect_revision_prompt,
    goal_critic_prompt,
    validate_goal_critique,
    validate_goal_document,
)


PhaseRunner = Callable[[str, str], Any]


def _json_object(raw: Any, *, phase: str) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str):
        raise ValueError(f"{phase} must return one JSON object")
    text = raw.strip()
    fenced = re.findall(r"```(?:json)?\s*(.*?)```", text, re.I | re.S)
    if len(fenced) > 1:
        raise ValueError(f"{phase} output contains multiple fenced blocks")
    if fenced:
        text = fenced[0].strip()
    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{phase} output is not valid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{phase} output must be one JSON object")
    return value


@dataclass(frozen=True)
class GoalGenerationResult:
    catalog: dict[str, Any]
    critique: dict[str, Any]
    prompts: dict[str, str]

    @property
    def accepted(self) -> bool:
        return self.critique["verdict"] == "pass"


class GoalProgram:
    """Small interface shared by generation, scheduling and the worker goal loop."""

    def __init__(self, *, include_paths: set[str], question_catalog: dict[str, Any],
                 verification_command: str, max_candidates: int = 5,
                 max_turns: int = 4,
                 path_exists: Callable[[str], bool] | None = None,
                 symbol_exists: Callable[[str, str], bool] | None = None) -> None:
        if not include_paths:
            raise ValueError("goal program requires mapped source paths")
        if not isinstance(max_candidates, int) or not 1 <= max_candidates <= 5:
            raise ValueError("max_candidates must be an integer from 1 through 5")
        if not isinstance(max_turns, int) or not 2 <= max_turns <= 12:
            raise ValueError("max_turns must be an integer from 2 through 12")
        if not str(verification_command).strip():
            raise ValueError("goal program requires an exact verification command")
        self.include_paths = set(include_paths)
        self.question_catalog = json.loads(json.dumps(question_catalog))
        self.verification_command = str(verification_command).strip()
        self.max_candidates = max_candidates
        self.max_turns = max_turns
        self.path_exists = path_exists
        self.symbol_exists = symbol_exists

    @staticmethod
    def parse_phase_output(raw: Any, *, phase: str) -> dict[str, Any]:
        return _json_object(raw, phase=phase)

    @staticmethod
    def _validated_phase(*, phase: str, prompt: str, run_phase: PhaseRunner,
                         validator: Callable[[dict[str, Any]], dict[str, Any]]) -> dict[str, Any]:
        try:
            return validator(_json_object(run_phase(phase, prompt), phase=phase))
        except ValueError as first_error:
            correction = f"{phase}_validation_correction"
            correction_prompt = (
                prompt.rstrip()
                + "\n\nThe deterministic validator rejected your prior response. Return one "
                "corrected JSON object for the same task, preserve scope, and invent no "
                f"evidence. Validator error: {str(first_error)[:500]}\n"
            )
            try:
                return validator(_json_object(
                    run_phase(correction, correction_prompt), phase=correction,
                ))
            except ValueError as second_error:
                raise ValueError(
                    f"{phase} failed deterministic validation after one correction: "
                    f"{second_error}"
                ) from second_error

    def generate(self, *, manifest: dict[str, Any], workspace: str,
                 adapter_context: str, run_phase: PhaseRunner) -> GoalGenerationResult:
        # Every goal must bind an accepted critical surface × meta-invariant cell. Without
        # one the architect's task is unsatisfiable, so stop before any model call.
        if not any(
            surface.get("critical") and surface.get("meta_question_refs")
            for surface in self.question_catalog["surface_map"]
        ):
            raise ValueError(
                "question catalog has no critical surface × meta-invariant cell; goal "
                "generation needs at least one exact security-critical THREAT_MODEL.md "
                "source reference"
            )
        prompts: dict[str, str] = {}
        prompts["architect"] = goal_architect_prompt(
            manifest=manifest, workspace=workspace, adapter_context=adapter_context,
            question_catalog=self.question_catalog, max_candidates=self.max_candidates,
        )
        def validator(value: dict[str, Any]) -> dict[str, Any]:
            if set(value) != {"schema_version", "goals"} or value.get("schema_version") != 2:
                raise ValueError(
                    "goal architect must emit schema_version 2 and only schema_version and goals; "
                    "project and attacker model are controller-owned"
                )
            bound_value = json.loads(json.dumps(value))
            bound_value["project"] = str(manifest.get("name") or "").strip()
            bound_value["attacker_model"] = str(
                self.question_catalog["attacker_model"]
            )
            validated = validate_goal_document(
                bound_value, question_catalog=self.question_catalog,
                include_paths=self.include_paths, max_candidates=self.max_candidates,
                path_exists=self.path_exists, symbol_exists=self.symbol_exists,
            )
            return validated
        document = self._validated_phase(
            phase="architect", prompt=prompts["architect"], run_phase=run_phase,
            validator=validator,
        )
        prompts["critic"] = goal_critic_prompt(
            manifest=manifest, workspace=workspace, adapter_context=adapter_context,
            goal_document=document, question_catalog=self.question_catalog,
        )
        critique = self._validated_phase(
            phase="critic", prompt=prompts["critic"], run_phase=run_phase,
            validator=lambda value: validate_goal_critique(
                value, goal_document=document, question_catalog=self.question_catalog,
            ),
        )
        for revision_index in (1, 2):
            if critique["verdict"] == "pass":
                break
            architect_phase = "architect_revision" if revision_index == 1 else "architect_revision_2"
            critic_phase = "critic_final" if revision_index == 1 else "critic_final_2"
            prompts[architect_phase] = goal_architect_revision_prompt(
                manifest=manifest, workspace=workspace, adapter_context=adapter_context,
                question_catalog=self.question_catalog, goal_document=document,
                critique=critique, max_candidates=self.max_candidates,
            )
            document = self._validated_phase(
                phase=architect_phase, prompt=prompts[architect_phase],
                run_phase=run_phase, validator=validator,
            )
            prompts[critic_phase] = goal_critic_prompt(
                manifest=manifest, workspace=workspace,
                adapter_context=adapter_context, goal_document=document,
                question_catalog=self.question_catalog,
            )
            critique = self._validated_phase(
                phase=critic_phase, prompt=prompts[critic_phase],
                run_phase=run_phase,
                validator=lambda value: validate_goal_critique(
                    value, goal_document=document,
                    question_catalog=self.question_catalog,
                ),
            )
        if critique["verdict"] != "pass":
            reasons = [str(item["reason"]) for item in critique["issues"]]
            reasons.extend(str(item["reason"]) for item in critique["omitted_goals"])
            raise ValueError(
                "independent goal critic rejected the twice-revised program: "
                + "; ".join(reasons)
            )
        catalog = json.loads(json.dumps(document))
        for goal in catalog["goals"]:
            goal["goal_prompt"] = compile_goal_prompt(
                goal, verification_command=self.verification_command,
                max_turns=self.max_turns,
            )
        return GoalGenerationResult(catalog=catalog, critique=critique, prompts=prompts)

    @staticmethod
    def schedule(*, catalog: dict[str, Any], lane_count: int = 1) -> dict[str, Any]:
        """Select one outcome for the existing generator lane and defer the rest."""
        if lane_count != 1:
            raise ValueError("goal scheduling is fixed to the existing single generator lane")
        goals = catalog.get("goals")
        if not isinstance(goals, list) or not goals:
            raise ValueError("goal catalog has no candidates")
        selected = str(goals[0]["id"])
        deferred = [
            {
                "id": f"goal-deferral-{index:03d}",
                "goal_id": str(goal["id"]),
                "reason": "Fixed existing generator-lane budget; a higher-ranked independent outcome was selected.",
                "next_action": "Run this exact compiled goal in a later bounded generator session.",
            }
            for index, goal in enumerate(goals[1:], start=1)
        ]
        return {
            "schema_version": 1,
            "lane_count": 1,
            "selected_goal_ids": [selected],
            "lanes": [[selected]],
            "deferred": deferred,
        }

    @staticmethod
    def selected_goal(*, catalog: dict[str, Any], schedule: dict[str, Any]) -> dict[str, Any]:
        selected = schedule.get("selected_goal_ids")
        if not isinstance(selected, list) or len(selected) != 1:
            raise ValueError("goal schedule must select exactly one goal")
        matches = [item for item in catalog["goals"] if item["id"] == selected[0]]
        if len(matches) != 1:
            raise ValueError("goal schedule references an unknown candidate")
        return matches[0]

    @staticmethod
    def concrete_question_refs(*, goal: dict[str, Any],
                               question_catalog: dict[str, Any]) -> list[str]:
        """Compile a selected surface × meta goal into executable question IDs."""
        surfaces = {str(item) for item in goal.get("surface_refs", [])}
        metas = {str(item) for item in goal.get("meta_question_refs", [])}
        refs = [
            str(question["id"])
            for question in question_catalog.get("questions", [])
            if str(question.get("surface_id") or "") in surfaces
            and str(question.get("meta_question_ref") or "") in metas
        ]
        refs = list(dict.fromkeys(refs))
        if not refs:
            raise ValueError(
                "selected goal has no concrete question dependencies for its accepted cell"
            )
        return refs

    @staticmethod
    def record_event(*, paths: tuple[Path, ...], event: dict[str, Any],
                     catalog: dict[str, Any]) -> dict[str, Any]:
        if not paths or any(not isinstance(path, Path) for path in paths):
            raise ValueError("goal event paths must be a non-empty tuple of Paths")
        allowed = {"generated", "selected", "deferred", "dispatched", "completed", "blocked"}
        if not isinstance(event, dict) or event.get("event") not in allowed:
            raise ValueError("unsupported goal event")
        goal_id = str(event.get("goal_id") or "")
        known = {str(item["id"]) for item in catalog["goals"]}
        if goal_id not in known:
            raise ValueError("goal event references an unknown goal")
        payload = dict(event)
        payload.setdefault("schema_version", 1)
        line = json.dumps(payload, sort_keys=True) + "\n"
        for path in paths:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as handle:
                handle.write(line)
        return payload

    @staticmethod
    def validate_outcome(*, goal_id: str, goal_status: dict[str, Any],
                         catalog: dict[str, Any]) -> dict[str, Any]:
        known = {str(item["id"]) for item in catalog["goals"]}
        if goal_id not in known:
            raise ValueError("goal outcome references an unknown goal")
        if not isinstance(goal_status, dict):
            raise ValueError("goal outcome status must be an object")
        outcome = str(goal_status.get("outcome") or "")
        verdict = str(goal_status.get("verdict") or "")
        allowed_outcomes = {
            "done", "blocked", "invalid_goal", "judge_transport_failed",
            "turn_budget_exhausted", "worker_failed",
        }
        if outcome not in allowed_outcomes or verdict not in {"done", "blocked", "continue"}:
            raise ValueError("goal outcome has an unsupported outcome or verdict")
        if verdict == "continue" and outcome != "turn_budget_exhausted":
            raise ValueError("continue is terminal only when the controller exhausts the turn budget")
        if (outcome == "done") != (verdict == "done"):
            raise ValueError("goal outcome and verdict are inconsistent")
        turns = goal_status.get("turns_used")
        if not isinstance(turns, int) or isinstance(turns, bool) or turns < 0:
            raise ValueError("goal outcome turns_used must be a non-negative integer")
        if outcome == "done" and verdict == "done":
            state = "completed"
        else:
            state = "blocked"
        return {
            "event": state,
            "goal_id": goal_id,
            "outcome": outcome or "missing",
            "verdict": verdict or "missing",
            "reason": str(goal_status.get("reason") or "")[:1_000],
            "turns_used": turns,
        }

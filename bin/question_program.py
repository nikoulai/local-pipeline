"""Typed orchestration for security-question generation and evidence accounting.

The controller owns provider credentials and process execution. QuestionProgram owns
phase sequencing, structural/semantic acceptance, deterministic selection coverage,
and evidence-based follow-up decisions. Model output remains untrusted until every
applicable gate succeeds.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Any, Callable

from hunt_questions import (
    QUESTION_PROFILES,
    SECURITY_OUTCOMES,
    _string,
    _strings,
    append_question_event,
    build_coverage_matrix,
    question_architect_revision_prompt,
    question_architect_prompt,
    question_critic_prompt,
    question_decomposer_prompt,
    source_symbol_exists,
    validate_meta_document,
    validate_question_catalog,
    validate_question_deferrals,
)
from question_blueprint import (
    architect_blueprint_section,
    coverage_record,
    critic_blueprint_section,
    decomposer_blueprint_section,
    revision_blueprint_section,
    validate_blueprint,
    validate_blueprint_coverage,
    validate_obligation_links,
)


PhaseRunner = Callable[[str, str], Any]
"""Run one isolated phase: (phase name, prompt) -> raw JSON text or an object."""


@dataclass(frozen=True)
class GenerationResult:
    meta_document: dict[str, Any]
    catalog: dict[str, Any]
    critique: dict[str, Any]
    prompts: dict[str, str]
    blueprint_coverage: dict[str, Any] | None = None

    @property
    def accepted(self) -> bool:
        return self.critique["verdict"] == "pass"

    def require_accepted(self) -> dict[str, Any]:
        if not self.accepted:
            details = [str(issue.get("reason", "")) for issue in self.critique["issues"]]
            details.extend(
                str(item.get("reason", "")) for item in self.critique["omitted_invariants"]
            )
            raise ValueError("independent question critic rejected the catalog: " + "; ".join(details))
        return self.catalog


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
    except json.JSONDecodeError:
        start = text.find("{")
        prefix = text[:start].strip() if start > 0 else ""
        if (
            start <= 0 or not prefix or len(prefix) > 500
            or any(char in prefix for char in "{}[]") or "```" in prefix
        ):
            raise ValueError(f"{phase} output is not one supported JSON object") from None
        try:
            value, end = json.JSONDecoder().raw_decode(text, start)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{phase} output is not valid JSON: {exc}") from exc
        if text[end:].strip():
            raise ValueError(f"{phase} output contains trailing data")
    if not isinstance(value, dict):
        raise ValueError(f"{phase} output must be one JSON object")
    return value


def _symbol_keys(value: Any) -> set[str]:
    text = re.sub(r"\s+", "", str(value)).lower()
    base = re.split(r"[(/]", text, maxsplit=1)[0]
    identifier = re.split(r"\.|::", base)[-1]
    return {text, base, identifier} - {""}


def _evidence_has_mapped_path(value: str, include_paths: set[str]) -> bool:
    return any(value == path or value.startswith(path + ":") for path in include_paths)


def evidence_has_source_observation(value: str, include_paths: set[str]) -> bool:
    """Require an in-scope path, line/range, and non-numeric human observation."""
    for path in include_paths:
        prefix = path + ":"
        if not value.startswith(prefix):
            continue
        detail = value[len(prefix):].strip()
        match = re.match(
            r"(?:lines?\s+)?\d+(?:\s*-\s*\d+)?(?:\s*:\s*|\s+)(.+)$",
            detail, re.IGNORECASE,
        )
        if match and re.search(r"[A-Za-z]", match.group(1)):
            return True
    return False


def compose_decomposer_catalog(
    value: dict[str, Any], *, meta_document: dict[str, Any],
    mapped_surfaces: list[dict[str, Any]],
) -> dict[str, Any]:
    """Inject controller-owned fields into a compact decomposer response."""
    # Adapt legacy schema-v2 objects for replay/backward compatibility while
    # still replacing their controller-owned surface records and meta fields.
    legacy = value.get("schema_version") == 2
    if legacy:
        legacy_surfaces = value.get("surface_map")
        if not isinstance(legacy_surfaces, list):
            raise ValueError("legacy decomposer surface_map must be a list")
        value = {
            "schema_version": 1,
            "surface_assignments": [{
                "surface_id": item.get("id") if isinstance(item, dict) else None,
                "meta_question_refs": (
                    item.get("meta_question_refs") if isinstance(item, dict) else None
                ),
            } for item in legacy_surfaces],
            "assumptions": value.get("assumptions"),
            "questions": value.get("questions"),
            "deferred": value.get("deferred"),
        }
    fields = {"schema_version", "surface_assignments", "assumptions", "questions", "deferred"}
    if set(value) != fields or value.get("schema_version") != 1:
        raise ValueError(
            "decomposer fragment fields must be exactly " + str(sorted(fields))
        )
    assignments = value.get("surface_assignments")
    if not isinstance(assignments, list):
        raise ValueError("decomposer surface_assignments must be a list")
    critical_surface_ids = {
        str(item["id"]) for item in mapped_surfaces if bool(item["critical"])
    }
    surface_ids = (
        {str(item["id"]) for item in mapped_surfaces}
        if legacy else critical_surface_ids
    )
    surface_by_id = {str(item["id"]): item for item in mapped_surfaces}
    meta_ids = {
        str(item["id"]) for item in meta_document["protocol_breaking_questions"]
    }
    by_surface: dict[str, list[str]] = {}
    for index, item in enumerate(assignments):
        label = f"surface_assignments[{index}]"
        if not isinstance(item, dict) or set(item) != {"surface_id", "meta_question_refs"}:
            raise ValueError(f"{label} must contain surface_id and meta_question_refs")
        surface_id = _string(item.get("surface_id"), label=f"{label}.surface_id")
        refs = _strings(
            item.get("meta_question_refs"), label=f"{label}.meta_question_refs",
        )
        if surface_id not in surface_ids or surface_id in by_surface:
            raise ValueError(f"{label}.surface_id is unknown or duplicated")
        if not set(refs) <= meta_ids or len(refs) != len(set(refs)):
            raise ValueError(f"{label}.meta_question_refs is unknown or duplicated")
        by_surface[surface_id] = refs
    missing = sorted(surface_ids - set(by_surface))
    if missing:
        raise ValueError("decomposer omitted surface assignments: " + ", ".join(missing))
    # Applicability is controller-owned consistency state. A question declares its exact
    # surface/meta cell even when the surface is noncritical searchable context; a structured
    # deferral declares a mandatory critical cell. Neither relation changes criticality.
    questions = value.get("questions")
    if isinstance(questions, list):
        for question in questions:
            if not isinstance(question, dict):
                continue
            surface_id = str(question.get("surface_id", ""))
            meta_id = str(question.get("meta_question_ref", ""))
            if surface_id in surface_by_id and meta_id in meta_ids:
                by_surface.setdefault(surface_id, []).append(meta_id)
    deferred = value.get("deferred")
    if isinstance(deferred, list):
        for item in deferred:
            if not isinstance(item, dict):
                continue
            refs = item.get("meta_question_refs")
            affected = item.get("affected_surfaces")
            if not isinstance(refs, list) or not isinstance(affected, list):
                continue
            for surface_id in affected:
                surface_id = str(surface_id)
                if surface_id not in critical_surface_ids:
                    continue
                for meta_id in refs:
                    meta_id = str(meta_id)
                    if meta_id in meta_ids:
                        by_surface.setdefault(surface_id, []).append(meta_id)
    by_surface = {
        surface_id: sorted(set(refs)) for surface_id, refs in by_surface.items()
    }
    surface_map = [
        {**surface, "meta_question_refs": by_surface.get(str(surface["id"]), [])}
        for surface in mapped_surfaces
    ]
    return {
        "schema_version": 2,
        "profile": meta_document["profile"],
        "project_type": meta_document["project_type"],
        "technologies": meta_document["technologies"],
        "attacker_model": meta_document["attacker_model"],
        "protocol_breaking_questions": meta_document["protocol_breaking_questions"],
        "surface_map": surface_map,
        "assumptions": value["assumptions"],
        "questions": value["questions"],
        "deferred": value["deferred"],
    }


def _line_range(value: str) -> tuple[int, int] | None:
    match = re.fullmatch(r"(?:lines?\s+)?(\d+)(?:\s*-\s*(\d+))?", value.strip(), re.I)
    if not match:
        return None
    first = int(match.group(1))
    return first, int(match.group(2) or first)


def _source_line_count(source_root: Path, path: str) -> int:
    try:
        return len((source_root / path).read_text(errors="replace").splitlines())
    except OSError:
        return 0


def _evidence_line(value: str, include_paths: set[str]) -> tuple[str, int] | None:
    for path in include_paths:
        prefix = path + ":"
        if not value.startswith(prefix):
            continue
        match = re.match(r"(?:lines?\s+)?(\d+)(?:\s*-\s*\d+)?(?:\s*:\s*|\s+).+$", value[len(prefix):].strip(), re.I)
        if match:
            return path, int(match.group(1))
    return None


class QuestionProgram:
    """Small interface shared by production hunts and known-bug replay."""

    def __init__(self, *, mode: str, include_paths: set[str],
                 mapped_surfaces: list[dict[str, Any]],
                 path_exists: Callable[[str], bool] | None = None,
                 symbol_exists: Callable[[str, str], bool] | None = None,
                 blueprint: dict[str, Any] | None = None) -> None:
        if mode not in QUESTION_PROFILES:
            raise ValueError(f"unsupported question profile: {mode}")
        if not include_paths:
            raise ValueError("question program requires at least one mapped source path")
        self.mode = mode
        self.include_paths = set(include_paths)
        self.mapped_surfaces = json.loads(json.dumps(mapped_surfaces))
        self.path_exists = path_exists
        self.symbol_exists = symbol_exists
        # The per-hunt question blueprint (question_blueprint.py) is optional so replay
        # and legacy callers keep their exact prompts. When present it is immutable input.
        self.blueprint = (
            None if blueprint is None
            else validate_blueprint(json.loads(json.dumps(blueprint)), mode=mode)
        )

    @staticmethod
    def parse_phase_output(raw: Any, *, phase: str) -> dict[str, Any]:
        """Apply the one-object envelope rule shared by every phase runner."""
        return _json_object(raw, phase=phase)

    @staticmethod
    def _validated_phase(*, phase: str, prompt: str, run_phase: PhaseRunner,
                         validator: Callable[[dict[str, Any]], dict[str, Any]]) -> dict[str, Any]:
        """Run one phase with bounded, validator-guided schema corrections.

        Architect and decomposer get up to three corrections because exact source-symbol
        and coverage validation can reveal more than one independent defect sequentially.
        Critic phases
        retain one; semantic revisions remain separately bounded by its loop.
        """
        max_corrections = 3 if phase in {"architect", "decomposer"} else 1
        active_phase = phase
        active_prompt = prompt
        last_error: ValueError | None = None
        for attempt in range(max_corrections + 1):
            try:
                value = QuestionProgram.parse_phase_output(
                    run_phase(active_phase, active_prompt), phase=active_phase,
                )
                return validator(value)
            except ValueError as error:
                last_error = error
                if attempt == max_corrections:
                    break
                suffix = "" if attempt == 0 else f"_{attempt + 1}"
                active_phase = f"{phase}_validation_correction{suffix}"
                active_prompt = (
                    prompt.rstrip()
                    + "\n\nYour previous response was rejected by the deterministic schema "
                    "validator. Return one corrected JSON object only for the same task. "
                    "Use exactly the requested fields, preserve the mapped scope, and do not "
                    "invent evidence. Validator error: "
                    + str(error)[:500]
                    + "\n"
                )
        assert last_error is not None
        raise ValueError(
            f"{phase} failed deterministic validation after {max_corrections} bounded "
            f"correction{'s' if max_corrections != 1 else ''}: {last_error}"
        ) from last_error

    def _validate_architect(self, value: dict[str, Any],
                            coverage_holder: dict[str, Any]) -> dict[str, Any]:
        """Validate a meta document and, under a blueprint, its obligation dispositions.

        ``blueprint_coverage`` is split off before meta validation so the immutable meta
        document and the downstream schema-v2 catalog keep their exact field sets.
        """
        if self.blueprint is None:
            return validate_meta_document(
                value, mode=self.mode, include_paths=self.include_paths,
                path_exists=self.path_exists, symbol_exists=self.symbol_exists,
            )
        if not isinstance(value, dict) or "blueprint_coverage" not in value:
            raise ValueError(
                "architect output must include blueprint_coverage with one entry per "
                "blueprint obligation"
            )
        meta_value = {key: item for key, item in value.items() if key != "blueprint_coverage"}
        meta = validate_meta_document(
            meta_value, mode=self.mode, include_paths=self.include_paths,
            path_exists=self.path_exists, symbol_exists=self.symbol_exists,
        )
        coverage = validate_blueprint_coverage(
            value["blueprint_coverage"], blueprint=self.blueprint, meta_document=meta,
            include_paths=self.include_paths, path_exists=self.path_exists,
            symbol_exists=self.symbol_exists,
        )
        coverage_holder["coverage"] = coverage
        return meta

    def generate(self, *, manifest: dict[str, Any], workspace: str,
                 adapter_context: str, run_phase: PhaseRunner) -> GenerationResult:
        prompts: dict[str, str] = {}
        blueprint = self.blueprint
        coverage_holder: dict[str, Any] = {}
        prompts["architect"] = question_architect_prompt(
            manifest=manifest, mode=self.mode, workspace=workspace,
            adapter_context=adapter_context,
            blueprint_section=(
                architect_blueprint_section(blueprint) if blueprint is not None else ""
            ),
            lens_ids=list(blueprint["lenses"]) if blueprint is not None else None,
        )
        meta = self._validated_phase(
            phase="architect", prompt=prompts["architect"], run_phase=run_phase,
            validator=lambda value: self._validate_architect(value, coverage_holder),
        )

        def critic_section() -> str:
            if blueprint is None:
                return ""
            return critic_blueprint_section(blueprint, coverage_holder["coverage"])

        prompts["critic"] = question_critic_prompt(
            manifest=manifest, workspace=workspace, adapter_context=adapter_context,
            meta_document=meta, mapped_surfaces=self.mapped_surfaces,
            blueprint_section=critic_section(),
        )
        critique = self._validated_phase(
            phase="critic", prompt=prompts["critic"], run_phase=run_phase,
            validator=lambda value: validate_question_critique(
                value, meta_document=meta, include_paths=self.include_paths,
                allow_blueprint_gap=blueprint is not None,
            ),
        )
        revision_phases = (
            ("architect_revision", "critic_final"),
            ("architect_revision_2", "critic_final_2"),
            ("architect_revision_3", "critic_final_3"),
            ("architect_revision_4", "critic_final_4"),
            ("architect_revision_5", "critic_final_5"),
            ("architect_revision_6", "critic_final_6"),
        )
        for architect_phase, critic_phase in revision_phases:
            if critique["verdict"] == "pass":
                break
            prompts[architect_phase] = question_architect_revision_prompt(
                manifest=manifest, mode=self.mode, workspace=workspace,
                adapter_context=adapter_context, meta_document=meta, critique=critique,
                blueprint_section=(
                    revision_blueprint_section(blueprint, coverage_holder["coverage"])
                    if blueprint is not None else ""
                ),
            )
            meta = self._validated_phase(
                phase=architect_phase, prompt=prompts[architect_phase],
                run_phase=run_phase,
                validator=lambda value: self._validate_architect(value, coverage_holder),
            )
            prompts[critic_phase] = question_critic_prompt(
                manifest=manifest, workspace=workspace, adapter_context=adapter_context,
                meta_document=meta, mapped_surfaces=self.mapped_surfaces,
                blueprint_section=critic_section(),
            )
            critique = self._validated_phase(
                phase=critic_phase, prompt=prompts[critic_phase],
                run_phase=run_phase,
                validator=lambda value: validate_question_critique(
                    value, meta_document=meta, include_paths=self.include_paths,
                    allow_blueprint_gap=blueprint is not None,
                ),
            )
        if critique["verdict"] == "fail":
            details = [str(issue.get("reason", "")) for issue in critique["issues"]]
            details.extend(
                str(item.get("reason", "")) for item in critique["omitted_invariants"]
            )
            raise ValueError(
                "independent critic rejected the six-times-revised meta document: "
                + "; ".join(details)
            )
        prompts["decomposer"] = question_decomposer_prompt(
            manifest=manifest, mode=self.mode, workspace=workspace,
            adapter_context=adapter_context, meta_document=meta,
            mapped_surfaces=self.mapped_surfaces,
            blueprint_section=(
                decomposer_blueprint_section(blueprint, coverage_holder["coverage"])
                if blueprint is not None else ""
            ),
        )
        links_holder: dict[str, Any] = {}

        def validate_decomposer(value: dict[str, Any]) -> dict[str, Any]:
            links: Any = None
            if blueprint is not None:
                if not isinstance(value, dict) or "obligation_links" not in value:
                    raise ValueError(
                        "decomposer fragment must include obligation_links for every "
                        "covered tier-1 blueprint obligation"
                    )
                links = value["obligation_links"]
                value = {key: item for key, item in value.items() if key != "obligation_links"}
            composed = compose_decomposer_catalog(
                value, meta_document=meta, mapped_surfaces=self.mapped_surfaces,
            )
            catalog = validate_question_catalog(
                composed, mode=self.mode, include_paths=self.include_paths,
                path_exists=self.path_exists, symbol_exists=self.symbol_exists,
                expected_surfaces=self.mapped_surfaces,
            )
            if blueprint is not None:
                links_holder["links"] = validate_obligation_links(
                    links, blueprint=blueprint, coverage=coverage_holder["coverage"],
                    catalog=catalog,
                )
            return catalog

        catalog = self._validated_phase(
            phase="decomposer", prompt=prompts["decomposer"], run_phase=run_phase,
            validator=validate_decomposer,
        )
        # The catalog must preserve the architect's immutable meta document.
        for field in (
            "profile", "project_type", "technologies", "attacker_model",
            "protocol_breaking_questions",
        ):
            if catalog[field] != meta[field]:
                raise ValueError(f"decomposer changed architect-owned field: {field}")
        record = (
            coverage_record(
                blueprint=blueprint, coverage=coverage_holder["coverage"],
                links=links_holder.get("links"),
            )
            if blueprint is not None else None
        )
        return GenerationResult(meta, catalog, critique, prompts, record)
    @staticmethod
    def record_event(*, paths: tuple[Path, ...], event: dict[str, Any],
                     catalog: dict[str, Any] | None = None) -> dict[str, Any]:
        """Validate and append one typed generation/scheduling/outcome event."""
        if not paths or any(not isinstance(path, Path) for path in paths):
            raise ValueError("question event paths must be a non-empty tuple of Paths")
        if not isinstance(event, dict):
            raise ValueError("question event must be an object")
        event_name = event.get("event")
        base_events = {"generated", "selected", "dispatched", "completed"}
        derived_suffixes = {
            "followup_dispatched": {"subtle", "other-classes"},
            "followup_skipped": {"subtle", "other-classes"},
            "independent_dispatch": {"daybreak"},
        }
        if event_name not in base_events | set(derived_suffixes):
            raise ValueError(f"unsupported question event: {event_name}")
        question_id = _string(
            event.get("question_id"), label="event.question_id", max_chars=96,
        )
        if catalog is not None:
            known = {str(item["id"]) for item in catalog["questions"]}
            if event_name in base_events:
                if question_id not in known or "parent_id" in event:
                    raise ValueError("base question events must reference one catalog question")
            else:
                parent_id = _string(
                    event.get("parent_id"), label="event.parent_id", max_chars=32,
                )
                if parent_id not in known or not question_id.startswith(parent_id + ":"):
                    raise ValueError("derived question events must reference a catalog parent")
                suffix = question_id[len(parent_id) + 1:]
                if suffix not in derived_suffixes[event_name]:
                    raise ValueError(f"unsupported {event_name} suffix: {suffix}")
        return append_question_event(paths, event)

    @staticmethod
    def schedule(*, catalog: dict[str, Any], lane_count: int = 5) -> dict[str, Any]:
        """Select minimum coverage work, defer the remainder, and form fixed lanes.

        Selection is deterministic and model-independent. It first preserves one
        absence question per meta invariant, then covers every critical
        surface/meta cell, then uses remaining slots to cover distinct mapped
        enforcement symbols before filling by priority.
        """
        if not isinstance(lane_count, int) or isinstance(lane_count, bool) or lane_count < 1:
            raise ValueError("lane_count must be a positive integer")
        questions = list(catalog["questions"])
        if len(questions) < lane_count:
            raise ValueError("catalog has fewer questions than the fixed lane count")
        priority = {"critical": 0, "high": 1, "medium": 2}

        def rank(item: dict[str, Any]) -> tuple[Any, ...]:
            return (
                priority.get(str(item.get("priority")), 9),
                0 if item.get("question_kind") == "absence" else 1,
                str(item.get("id")),
            )

        def enforcement_identities(item: dict[str, Any]) -> set[tuple[str, str]]:
            """Canonical source identities used only for deterministic diversity."""
            identities: set[tuple[str, str]] = set()
            for point in item.get("enforcement_points", []):
                path = str(point.get("path", "")).strip()
                keys = _symbol_keys(point.get("symbol", ""))
                if path and keys:
                    # The shortest key is the unqualified identifier for ordinary
                    # ``Type::method`` and ``module.function`` source locators.
                    identities.add((path, min(keys, key=lambda value: (len(value), value))))
            return identities

        selected: set[str] = set()
        meta_ids = [str(item["id"]) for item in catalog["protocol_breaking_questions"]]
        for meta_id in meta_ids:
            candidates = sorted(
                (
                    item for item in questions
                    if item["meta_question_ref"] == meta_id
                    and item["question_kind"] == "absence"
                ),
                key=rank,
            )
            if candidates:
                selected.add(str(candidates[0]["id"]))

        uncovered_cells: list[tuple[str, str]] = []
        for surface in catalog["surface_map"]:
            if not surface["critical"]:
                continue
            for meta_id in surface["meta_question_refs"]:
                candidates = sorted(
                    (
                        item for item in questions
                        if item["surface_id"] == surface["id"]
                        and item["meta_question_ref"] == meta_id
                    ),
                    key=rank,
                )
                if candidates:
                    selected.add(str(candidates[0]["id"]))
                else:
                    uncovered_cells.append((str(surface["id"]), str(meta_id)))

        ranked_questions = sorted(questions, key=rank)
        covered_by_meta: dict[str, set[tuple[str, str]]] = {
            meta_id: {
                identity
                for item in questions
                if str(item["id"]) in selected
                and str(item["meta_question_ref"]) == meta_id
                for identity in enforcement_identities(item)
            }
            for meta_id in meta_ids
        }
        while len(selected) < lane_count:
            made_progress = False
            for meta_id in meta_ids:
                candidates = [
                    item for item in ranked_questions
                    if str(item["id"]) not in selected
                    and str(item["meta_question_ref"]) == meta_id
                    and enforcement_identities(item) - covered_by_meta[meta_id]
                ]
                if not candidates:
                    continue
                item = candidates[0]
                selected.add(str(item["id"]))
                covered_by_meta[meta_id].update(enforcement_identities(item))
                made_progress = True
                if len(selected) >= lane_count:
                    break
            if not made_progress:
                break

        covered_enforcement = {
            identity
            for item in questions
            if str(item["id"]) in selected
            for identity in enforcement_identities(item)
        }
        for item in ranked_questions:
            if len(selected) >= lane_count:
                break
            item_id = str(item["id"])
            identities = enforcement_identities(item)
            if item_id in selected or not identities - covered_enforcement:
                continue
            selected.add(item_id)
            covered_enforcement.update(identities)

        for item in ranked_questions:
            if len(selected) >= lane_count:
                break
            selected.add(str(item["id"]))

        selected_questions = sorted(
            (item for item in questions if item["id"] in selected), key=rank,
        )
        lanes: list[list[str]] = [[] for _ in range(lane_count)]
        for index, item in enumerate(selected_questions):
            lanes[index % lane_count].append(str(item["id"]))
        if any(not lane for lane in lanes):
            raise ValueError("deterministic scheduling produced an empty lane")

        deferrals: list[dict[str, Any]] = []
        next_id = 1
        for item in sorted(questions, key=lambda question: str(question["id"])):
            if item["id"] in selected:
                continue
            deferrals.append({
                "id": f"dq-{next_id:03d}",
                "question_ids": [str(item["id"])],
                "meta_question_refs": [str(item["meta_question_ref"])],
                "affected_surfaces": [str(item["surface_id"])],
                "budget_reason": "Fixed five-lane budget after minimum invariant and surface coverage.",
                "next_action": "Run this exact generated question in a later bounded lane.",
            })
            next_id += 1
        for surface_id, meta_id in uncovered_cells:
            deferrals.append({
                "id": f"dq-{next_id:03d}",
                "question_ids": [],
                "meta_question_refs": [meta_id],
                "affected_surfaces": [surface_id],
                "budget_reason": "No generated question directly serves this mapped coverage cell.",
                "next_action": "Map a source-answerable question for this exact surface and invariant.",
            })
            next_id += 1
        coverage = QuestionProgram.validate_selection(
            catalog=catalog, selected_question_ids=selected, deferrals=deferrals,
        )
        return {
            "schema_version": 1,
            "lane_count": lane_count,
            "lanes": lanes,
            "deferred": deferrals,
            "coverage": coverage,
        }

    @staticmethod
    def validate_selection(*, catalog: dict[str, Any], selected_question_ids: set[str],
                           deferrals: list[dict[str, Any]]) -> dict[str, Any]:
        available = {str(item["id"]) for item in catalog["questions"]}
        if not selected_question_ids or not selected_question_ids <= available:
            raise ValueError("selection must contain only known, nonempty question IDs")
        validate_question_deferrals(deferrals, catalog=catalog, label="plan deferred")
        deferred_ids = {
            question_id for item in deferrals for question_id in item["question_ids"]
        }
        both = selected_question_ids & deferred_ids
        if both:
            raise ValueError(f"questions cannot be selected and deferred: {', '.join(sorted(both))}")
        matrix = build_coverage_matrix(
            catalog, selected_question_ids=selected_question_ids, deferrals=deferrals,
        )
        uncovered = [cell["cell_id"] for cell in matrix["cells"] if cell["status"] == "uncovered"]
        if uncovered:
            raise ValueError(
                "plan leaves critical surface/meta cells uncovered and undeferred: "
                + ", ".join(uncovered)
            )
        meta_coverage = []
        for meta in catalog["protocol_breaking_questions"]:
            meta_id = str(meta["id"])
            serving = [
                item for item in catalog["questions"]
                if item["meta_question_ref"] == meta_id
            ]
            selected_serving = [item for item in serving if item["id"] in selected_question_ids]
            selected_absence = [
                item for item in selected_serving if item["question_kind"] == "absence"
            ]
            required_deferrals: set[str] = set()
            if not selected_serving:
                required_deferrals = {str(item["id"]) for item in serving}
            elif not selected_absence:
                required_deferrals = {
                    str(item["id"]) for item in serving if item["question_kind"] == "absence"
                }
            if not required_deferrals <= deferred_ids:
                missing = sorted(required_deferrals - deferred_ids)
                raise ValueError(
                    f"{meta_id} needs a selected serving and absence question, or explicit "
                    f"deferrals for: {', '.join(missing)}"
                )
            meta_coverage.append({
                "meta_question_ref": meta_id,
                "selected_question_ids": [str(item["id"]) for item in selected_serving],
                "selected_absence_ids": [str(item["id"]) for item in selected_absence],
                "deferred_question_ids": sorted(required_deferrals),
                "status": "covered" if selected_absence else "deferred",
            })
        unaccounted = available - selected_question_ids - deferred_ids
        if unaccounted:
            raise ValueError(
                "every unselected generated question must be deferred explicitly by ID: "
                + ", ".join(sorted(unaccounted))
            )
        return {
            **matrix,
            "selected_question_ids": sorted(selected_question_ids),
            "deferred_question_ids": sorted(deferred_ids),
            "meta_coverage": meta_coverage,
        }

    @staticmethod
    def deferrals_for_selection(*, catalog: dict[str, Any],
                                selected_question_ids: set[str]) -> list[dict[str, Any]]:
        """Compile complete structured deferrals for an external planner selection.

        The planner selects work; it does not own coverage accounting. This keeps
        catalog-level applicability deferrals intact and makes every omitted
        generated question explicit without asking a model to reproduce a matrix.
        """
        questions = {str(item["id"]): item for item in catalog["questions"]}
        if not selected_question_ids or not selected_question_ids <= set(questions):
            raise ValueError("selection must contain only known, nonempty question IDs")
        compiled: list[dict[str, Any]] = []

        def append(*, question_ids: list[str], meta_refs: list[str],
                   surfaces: list[str], reason: str, next_action: str) -> None:
            compiled.append({
                "id": f"dq-{len(compiled) + 1:03d}",
                "question_ids": question_ids,
                "meta_question_refs": meta_refs,
                "affected_surfaces": surfaces,
                "budget_reason": reason,
                "next_action": next_action,
            })

        for question_id, item in sorted(questions.items()):
            if question_id in selected_question_ids:
                continue
            append(
                question_ids=[question_id],
                meta_refs=[str(item["meta_question_ref"])],
                surfaces=[str(item["surface_id"])],
                reason="Fixed planner lane budget after higher-priority selected questions.",
                next_action="Run this exact generated question in a later bounded lane.",
            )

        matrix = build_coverage_matrix(
            catalog, selected_question_ids=selected_question_ids, deferrals=compiled,
        )
        uncovered = {
            (str(cell["surface_id"]), str(cell["meta_question_ref"]))
            for cell in matrix["cells"] if cell["status"] == "uncovered"
        }
        validate_question_deferrals(catalog.get("deferred", []), catalog=catalog)
        for item in catalog.get("deferred", []):
            refs = [str(value) for value in item["meta_question_refs"]]
            surfaces = [
                str(value) for value in item["affected_surfaces"]
                if any((str(value), meta_id) in uncovered for meta_id in refs)
            ]
            if not surfaces:
                continue
            append(
                question_ids=[], meta_refs=refs, surfaces=surfaces,
                reason=str(item["budget_reason"]),
                next_action=str(item["next_action"]),
            )
            uncovered = {
                cell for cell in uncovered
                if not (cell[0] in surfaces and cell[1] in refs)
            }
        for surface_id, meta_id in sorted(uncovered):
            append(
                question_ids=[], meta_refs=[meta_id], surfaces=[surface_id],
                reason="No generated question directly serves this mapped coverage cell.",
                next_action="Map a source-answerable question for this exact surface and invariant.",
            )
        QuestionProgram.validate_selection(
            catalog=catalog, selected_question_ids=selected_question_ids,
            deferrals=compiled,
        )
        return compiled

    @staticmethod
    def validate_outcome(*, result: dict[str, Any], catalog: dict[str, Any],
                         question_ids: set[str], source_root: Path | None = None) -> dict[str, Any]:
        """Normalize one worker pass and require receipts for every dispatched question."""
        questions = {
            str(item["id"]): item for item in catalog["questions"] if item["id"] in question_ids
        }
        assumptions = {str(item["id"]): item for item in catalog["assumptions"]}
        include_paths = {str(item["path"]) for item in catalog["surface_map"]}
        receipts = result.get("question_receipts")
        if not isinstance(receipts, list):
            raise ValueError("attack-agent result question_receipts must be a list")
        receipt_fields = {
            "question_id", "assumption_id", "source_locations", "falsification_performed",
            "falsification", "outcome", "blocking_evidence",
        }
        by_question: dict[str, dict[str, Any]] = {}
        for index, receipt in enumerate(receipts):
            label = f"question_receipts[{index}]"
            if not isinstance(receipt, dict) or set(receipt) not in (
                receipt_fields, receipt_fields | {"mechanism_id"}
            ):
                raise ValueError(f"{label} must contain exactly {sorted(receipt_fields)}")
            question_id = receipt.get("question_id")
            question = questions.get(str(question_id))
            if question is None or question_id in by_question:
                raise ValueError(f"{label}.question_id is unknown, unselected, or duplicated")
            if receipt.get("assumption_id") != question["assumption_id"]:
                raise ValueError(f"{label}.assumption_id does not match the catalog question")
            assumption = assumptions[str(question["assumption_id"])]
            locations = receipt.get("source_locations")
            if not isinstance(locations, list) or not locations:
                raise ValueError(f"{label}.source_locations must be non-empty")
            expanded_locations = []
            for location in locations:
                if not isinstance(location, dict) or set(location) != {"path", "symbol", "lines"}:
                    expanded_locations.append(location)
                    continue
                raw_lines = location.get("lines")
                parts = (
                    [part.strip() for part in re.split(r"[,;]", raw_lines) if part.strip()]
                    if isinstance(raw_lines, str) else []
                )
                if len(parts) > 1 and all(_line_range(part) is not None for part in parts):
                    expanded_locations.extend({**location, "lines": part} for part in parts)
                else:
                    expanded_locations.append(location)
            locations = expanded_locations
            normalized_locations = []
            for location_index, location in enumerate(locations):
                location_label = f"{label}.source_locations[{location_index}]"
                if not isinstance(location, dict) or set(location) != {"path", "symbol", "lines"}:
                    raise ValueError(f"{location_label} must contain path, symbol, and lines")
                path = _string(location.get("path"), label=f"{location_label}.path", max_chars=300)
                symbol = _string(location.get("symbol"), label=f"{location_label}.symbol")
                lines = location.get("lines")
                if path not in include_paths or not isinstance(lines, str):
                    raise ValueError(f"{location_label} must use an in-scope path and string lines")
                parsed_lines = _line_range(lines)
                if parsed_lines is None:
                    raise ValueError(f"{location_label}.lines must be a line or inclusive line range")
                if source_root is not None:
                    first, last = parsed_lines
                    line_count = _source_line_count(source_root, path)
                    if not (1 <= first <= last <= line_count):
                        raise ValueError(f"{location_label}.lines is outside {path}")
                    if not source_symbol_exists(source_root, path, symbol):
                        raise ValueError(f"{location_label}.symbol does not exist in {path}")
                normalized_locations.append({"path": path, "symbol": symbol.strip(), "lines": lines.strip()})
            performed = receipt.get("falsification_performed")
            if not isinstance(performed, bool):
                raise ValueError(f"{label}.falsification_performed must be boolean")
            falsification = receipt.get("falsification")
            if not isinstance(falsification, str):
                raise ValueError(f"{label}.falsification must be a string")
            if performed:
                _string(falsification, label=f"{label}.falsification")
            outcome = receipt.get("outcome")
            if outcome not in {"falsified", "surviving", "blocked"}:
                raise ValueError(f"{label}.outcome is unsupported")
            blocking = _strings(
                receipt.get("blocking_evidence", []), label=f"{label}.blocking_evidence",
                allow_empty=True,
            )
            if any(not evidence_has_source_observation(item, include_paths) for item in blocking):
                raise ValueError(
                    f"{label}.blocking_evidence requires an in-scope path, line/range, and observation"
                )
            if source_root is not None:
                for item in blocking:
                    cited = _evidence_line(item, include_paths)
                    if cited is None or not (1 <= cited[1] <= _source_line_count(source_root, cited[0])):
                        raise ValueError(f"{label}.blocking_evidence cites a nonexistent source line")
            if outcome in {"falsified", "blocked"} and not blocking:
                raise ValueError(f"{label}.outcome={outcome} requires blocking evidence")
            if outcome in {"falsified", "surviving"} and not performed:
                raise ValueError(f"{label}.outcome={outcome} requires performed falsification")
            if outcome in {"falsified", "surviving"}:
                for point in question["enforcement_points"]:
                    reached = any(
                        location["path"] == point["path"]
                        and _symbol_keys(location["symbol"]) & _symbol_keys(point["symbol"])
                        for location in normalized_locations
                    )
                    if not reached:
                        raise ValueError(
                            f"{label}.outcome={outcome} requires examination of "
                            f"{point['path']}:{point['symbol']}"
                        )
            if receipt.get("mechanism_id", assumption["mechanism_id"]) != assumption["mechanism_id"]:
                raise ValueError(f"{label}.mechanism_id does not match the canonical assumption")
            receipt["source_locations"] = normalized_locations
            receipt["blocking_evidence"] = blocking
            receipt["mechanism_id"] = assumption["mechanism_id"]
            by_question[str(question_id)] = receipt
        if set(by_question) != question_ids:
            missing = sorted(question_ids - set(by_question))
            raise ValueError(f"worker pass is missing question receipts: {', '.join(missing)}")

        surviving = {qid for qid, receipt in by_question.items() if receipt["outcome"] == "surviving"}
        active_candidates: set[str] = set()
        for candidate in result.get("candidates", []):
            question_id = str(candidate.get("question_id", ""))
            question = questions.get(question_id)
            if question is None or candidate.get("assumption_id") != question["assumption_id"]:
                raise ValueError("every candidate must reference its selected question and assumption")
            evidence = candidate.get("evidence", [])
            if not isinstance(evidence, list):
                raise ValueError("candidate evidence must be a list")
            source_evidence = [
                str(item) for item in evidence
                if evidence_has_source_observation(str(item), include_paths)
            ]
            non_evidence = [str(item) for item in evidence if str(item) not in source_evidence]
            candidate["evidence"] = source_evidence
            if non_evidence:
                result.setdefault("coverage_gaps", []).extend(
                    f"Unverified candidate note (not evidence): {item}" for item in non_evidence
                )
            if candidate.get("status") in {"lead", "candidate", "needs_live"}:
                if not source_evidence:
                    raise ValueError("surviving candidates require source evidence")
                active_candidates.add(question_id)
        if active_candidates != surviving:
            raise ValueError("active candidates and surviving question receipts must match exactly")
        result["question_receipts"] = receipts
        result["tested_mechanisms"] = sorted({
            str(receipt["mechanism_id"]) for receipt in receipts
        })
        result["source_examined"] = sorted({
            f"{location['path']}:{location['symbol']}"
            + (f":{location['lines']}" if location["lines"] else "")
            for receipt in receipts for location in receipt["source_locations"]
        })
        return result

    @staticmethod
    def adaptive_followups(*, mode: str, initial: dict[str, Any],
                           subtle: dict[str, Any] | None = None,
                           catalog: dict[str, Any], question_ids: set[str]) -> tuple[bool, bool, str]:
        """Continue only for missing, blocked, or surviving evidence-backed questions."""
        if mode == "deep":
            return True, True, "deep profile always runs both bounded follow-ups"
        if mode != "balanced":
            raise ValueError(f"unsupported question profile: {mode}")

        def unresolved(passes: list[dict[str, Any]]) -> list[str]:
            latest: dict[str, dict[str, Any]] = {}
            for pass_result in passes:
                for receipt in pass_result.get("question_receipts", []):
                    latest[str(receipt.get("question_id"))] = receipt
            return sorted(
                question_id for question_id in question_ids
                if question_id not in latest
                or latest[question_id].get("outcome") != "falsified"
                or latest[question_id].get("falsification_performed") is not True
                or not latest[question_id].get("blocking_evidence")
            )

        initial_unresolved = unresolved([initial])
        if not initial_unresolved:
            return False, False, "every selected question has source-backed falsification evidence"
        if subtle is None:
            return True, False, (
                "initial receipts leave surviving, blocked, or missing questions: "
                + ", ".join(initial_unresolved)
            )
        remaining = unresolved([initial, subtle])
        return True, bool(remaining), (
            "follow-up receipts still leave surviving, blocked, or missing questions: "
            + ", ".join(remaining)
            if remaining else
            "all selected questions now have source-backed falsification evidence"
        )


def validate_question_critique(value: Any, *, meta_document: dict[str, Any],
                               include_paths: set[str],
                               allow_blueprint_gap: bool = False) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {
        "schema_version", "verdict", "issues", "omitted_invariants"
    } or value.get("schema_version") != 1:
        raise ValueError("question critique must be a schema_version=1 object with exact fields")
    if value.get("verdict") not in {"pass", "fail"}:
        raise ValueError("question critique verdict must be pass or fail")
    issues = value.get("issues")
    omitted = value.get("omitted_invariants")
    if not isinstance(issues, list) or not isinstance(omitted, list):
        raise ValueError("question critique issues and omitted_invariants must be lists")
    valid_ids = {
        str(item["id"]) for item in meta_document["protocol_breaking_questions"]
    }
    codes = {
        "generic_invariant", "local_not_survival", "overlapping_invariant",
        "unanswerable", "mechanism_invariant", "uncovered_boundary",
    }
    if allow_blueprint_gap:
        codes.add("blueprint_gap")
    for index, issue in enumerate(issues):
        if not isinstance(issue, dict) or set(issue) != {"code", "question_id", "reason"}:
            raise ValueError(f"critique issues[{index}] must contain code, question_id, reason")
        if issue.get("code") not in codes:
            raise ValueError(f"critique issues[{index}].code is unsupported")
        question_id = issue.get("question_id")
        if not isinstance(question_id, str) or (question_id and question_id not in valid_ids):
            raise ValueError(f"critique issues[{index}].question_id is unknown")
        _string(issue.get("reason"), label=f"critique issues[{index}].reason")
    for index, item in enumerate(omitted):
        if not isinstance(item, dict) or set(item) != {
            "invariant", "source_basis", "attacker_path", "outcome", "reason",
        }:
            raise ValueError(
                f"critique omitted_invariants[{index}] must contain exactly invariant, "
                "source_basis, attacker_path, outcome, reason"
            )
        _string(item.get("invariant"), label=f"critique omitted_invariants[{index}].invariant")
        _string(
            item.get("attacker_path"), label=f"critique omitted_invariants[{index}].attacker_path",
        )
        if item.get("outcome") not in SECURITY_OUTCOMES:
            raise ValueError(
                f"critique omitted_invariants[{index}].outcome must be one of "
                f"{', '.join(SECURITY_OUTCOMES)}; a property outside the documented security "
                "contract is not an omitted invariant"
            )
        _string(item.get("reason"), label=f"critique omitted_invariants[{index}].reason")
        basis = _strings(
            item.get("source_basis"), label=f"critique omitted_invariants[{index}].source_basis",
        )
        if any(not _evidence_has_mapped_path(entry, include_paths) for entry in basis):
            raise ValueError("omitted invariant source_basis must cite mapped source")
    consistent = (value["verdict"] == "pass" and not issues and not omitted) or (
        value["verdict"] == "fail" and bool(issues or omitted)
    )
    if not consistent:
        raise ValueError("question critique verdict and issue lists are inconsistent")
    return value

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))

from hunt_questions import (  # noqa: E402
    SECURITY_OUTCOMES,
    adaptive_followups,
    append_question_event,
    build_coverage_matrix,
    derive_mapped_surfaces,
    normalize_mechanism_id,
    question_architect_revision_prompt,
    question_critic_prompt,
    question_decomposer_prompt,
    render_question_catalog,
    render_question_log,
    skipped_pass,
    source_symbol_exists,
    validate_meta_document,
    validate_question_catalog,
    validate_question_history,
)
from question_program import (  # noqa: E402
    QuestionProgram,
    compose_decomposer_catalog,
    validate_question_critique,
)
import huntctl  # noqa: E402


def catalog() -> dict:
    questions = []
    assumptions = []
    for index in range(1, 9):
        assumption_id = f"as-{index:03d}"
        statement = f"Every write path keeps guard {index} in place."
        assumptions.append({
            "id": assumption_id,
            "meta_question_ref": "mq-001",
            "statement": statement,
            "mechanism_id": "authorization.guard",
        })
        questions.append({
            "id": f"qi-{index:03d}",
            "track": "independent",
            "technology": "backend_service",
            "question_kind": "absence" if index <= 4 else "bypass",
            "meta_question_ref": "mq-001",
            "assumption_id": assumption_id,
            "assumption_under_test": statement,
            "surface_id": "surface-001",
            "slice": f"route-{index}",
            "question": f"Can an unauthenticated caller bypass guard {index}?",
            "security_property": "Only authenticated callers reach the state change.",
            "attacker_path": "Remote request reaches the mapped handler.",
            "enforcement_points": [{
                "path": "src/app.py",
                "symbol": f"handler_{index}",
                "reason": "The handler enforces the authorization boundary.",
            }],
            "evidence_required": ["Call trace and a negative control."],
            "falsification_test": "Invoke the handler without credentials in a local test.",
            "priority": "high",
            "history_basis": [],
            "parent_id": "",
        })
    return {
        "schema_version": 2,
        "profile": "balanced",
        "project_type": "HTTP backend",
        "technologies": ["backend_service"],
        "attacker_model": {
            "capabilities": ["Send remote requests."],
            "non_capabilities": ["No server credentials."],
        },
        "protocol_breaking_questions": [{
            "id": "mq-001",
            "question": "Can an unauthenticated caller mutate protected state?",
            "invariant": "Protected state changes only under authenticated authority.",
            "source_basis": [{"path": "src/app.py", "symbol": "handler_1"}],
        }],
        "surface_map": [{
            "id": "surface-001", "path": "src/app.py", "symbol": "",
            "kind": "component", "critical": True, "meta_question_refs": ["mq-001"],
        }],
        "assumptions": assumptions,
        "questions": questions,
        "deferred": [],
    }


def meta_document(value: dict) -> dict:
    return {
        "schema_version": 1,
        "profile": value["profile"],
        "project_type": value["project_type"],
        "technologies": value["technologies"],
        "attacker_model": value["attacker_model"],
        "protocol_breaking_questions": value["protocol_breaking_questions"],
    }


def validate(value: dict) -> dict:
    return validate_question_catalog(
        value, mode="balanced", include_paths={"src/app.py", "src/other.py"},
        path_exists=lambda path: path in {"src/app.py", "src/other.py"},
        symbol_exists=lambda path, symbol: symbol.startswith("handler_"),
    )


def deferral(item_id: str, question_ids: list[str], *, surface: str = "surface-001") -> dict:
    return {
        "id": item_id,
        "question_ids": question_ids,
        "meta_question_refs": ["mq-001"],
        "affected_surfaces": [surface],
        "budget_reason": "Balanced lane budget reserved for another critical cell.",
        "next_action": "Run the deferred source trace and negative control next.",
    }


def receipt(question: dict, *, outcome: str = "falsified") -> dict:
    point = question["enforcement_points"][0]
    return {
        "question_id": question["id"],
        "assumption_id": question["assumption_id"],
        "source_locations": [{
            "path": point["path"], "symbol": point["symbol"], "lines": "10-20",
        }],
        "falsification_performed": outcome != "blocked",
        "falsification": "Local negative control and exact guard trace." if outcome != "blocked" else "",
        "outcome": outcome,
        "blocking_evidence": (
            [f"{point['path']}:10 the guard rejects the request"]
            if outcome in {"falsified", "blocked"} else []
        ),
    }


def worker_result(value: dict, *, surviving: bool = False) -> dict:
    receipts = [receipt(question) for question in value["questions"]]
    candidates = []
    if surviving:
        receipts[0] = receipt(value["questions"][0], outcome="surviving")
        candidates.append({
            "question_id": "qi-001", "assumption_id": "as-001",
            "title": "Guard one is absent", "status": "lead",
            "root_cause": "Guard 1 is not consulted before the write.",
            "attacker_path": "Unauthenticated request reaches handler 1.",
            "violated_invariant": "Protected state changes without authority.",
            "evidence": ["src/app.py:10 write lacks guard 1"],
            "poc": "Invoke handler 1 without credentials and a non-exploit control.",
        })
    return {
        "pass": "initial", "summary": "All selected questions answered.",
        "source_examined": [], "tested_mechanisms": [],
        "assumptions_preconditions": [], "rejected_paths": [],
        "candidates": candidates, "coverage_gaps": [],
        "question_receipts": receipts,
    }


class QuestionCatalogTests(unittest.TestCase):
    def test_surface_derivation_keeps_scope_and_ignores_prose_locators(self) -> None:
        surfaces = derive_mapped_surfaces(
            include_paths={"src/app.py"},
            components_text="- `src/app.py:handler_1` is a component; `src/app.py:10 some prose` is not a symbol.",
            threat_model_text="Trust boundary: `src/app.py:handler_2`.",
        )
        self.assertEqual(
            [(item["path"], item["symbol"], item["kind"]) for item in surfaces],
            [
                ("src/app.py", "", "component"),
                ("src/app.py", "handler_1", "component"),
                ("src/app.py", "handler_2", "trust_boundary"),
            ],
        )
        self.assertEqual([item["critical"] for item in surfaces], [False, False, True])

    def test_noncritical_scope_file_may_have_no_meta_assignment(self) -> None:
        value = catalog()
        value["surface_map"][0]["critical"] = False
        value["surface_map"][0]["meta_question_refs"] = []
        for item in value["questions"]:
            item["surface_id"] = "surface-002"
            item["enforcement_points"][0]["path"] = "src/other.py"
        value["surface_map"].append({
            "id": "surface-002", "path": "src/other.py", "symbol": "",
            "kind": "trust_boundary", "critical": True,
            "meta_question_refs": ["mq-001"],
        })
        self.assertIs(validate(value), value)

    def test_noncritical_searchable_surface_may_own_nonmandatory_question(self) -> None:
        value = catalog()
        value["surface_map"][0]["critical"] = False
        self.assertIs(validate(value), value)
        matrix = build_coverage_matrix(value)
        self.assertTrue(matrix["complete"])
        self.assertEqual(matrix["cells"], [])

    def test_noncritical_searchable_surface_cannot_be_deferred(self) -> None:
        value = catalog()
        value["surface_map"][0]["critical"] = False
        value["surface_map"][0]["meta_question_refs"] = []
        value["surface_map"].append({
            "id": "surface-002", "path": "src/other.py", "symbol": "",
            "kind": "trust_boundary", "critical": True,
            "meta_question_refs": ["mq-001"],
        })
        for item in value["questions"]:
            item["surface_id"] = "surface-002"
            item["enforcement_points"][0]["path"] = "src/other.py"
        value["deferred"].append(deferral("dq-001", [], surface="surface-001"))
        with self.assertRaisesRegex(ValueError, "only when deferring a named question"):
            validate(value)

    def test_numeric_threat_locator_promotes_path_not_fake_symbol(self) -> None:
        surfaces = derive_mapped_surfaces(
            include_paths={"src/app.py"},
            threat_model_text="Trust boundary: `src/app.py:10-20,30,40-41`.",
        )
        self.assertIn(
            {
                "id": "surface-002", "path": "src/app.py", "symbol": "",
                "kind": "trust_boundary", "critical": True, "meta_question_refs": [],
            },
            surfaces,
        )
        self.assertFalse(any(item["symbol"] == "10-20,30,40-41" for item in surfaces))

    def test_valid_catalog_renders(self) -> None:
        value = catalog()
        self.assertIs(validate(value), value)
        rendered = render_question_catalog(value)
        self.assertIn("# Security question catalog", rendered)
        self.assertIn("qi-008", rendered)
        self.assertIn("Deterministic coverage matrix", rendered)
        self.assertIn("surface-001:mq-001", rendered)

    def test_out_of_scope_enforcement_point_is_rejected(self) -> None:
        value = catalog()
        value["questions"][0]["enforcement_points"][0]["path"] = "vendor/other.py"
        with self.assertRaisesRegex(ValueError, "outside mapped scope"):
            validate(value)

    def test_nonexistent_enforcement_symbol_is_rejected(self) -> None:
        value = catalog()
        value["questions"][0]["enforcement_points"][0]["symbol"] = "invented_handler"
        with self.assertRaisesRegex(ValueError, "symbol does not exist"):
            validate(value)

    def test_narrow_surface_requires_matching_enforcement_symbol(self) -> None:
        value = catalog()
        value["surface_map"][0]["symbol"] = "handler_1"
        value["questions"][0]["enforcement_points"][0]["symbol"] = "handler_2"
        with self.assertRaisesRegex(ValueError, "declared surface symbol"):
            validate(value)

    def test_symbol_in_comment_or_string_does_not_exist(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "src" / "app.py"
            source.parent.mkdir()
            source.write_text(
                "# only a comment mentions invented_handler\n"
                "text = 'invented_handler is also a string'\n"
                "def real_handler():\n    return True\n"
            )
            self.assertFalse(source_symbol_exists(root, "src/app.py", "invented_handler"))
            self.assertFalse(source_symbol_exists(root, "src/app.py", "real_hand"))
            self.assertTrue(source_symbol_exists(root, "src/app.py", "real_handler"))

    def test_rust_doc_backticks_do_not_blank_real_symbols(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "src" / "builder.rs"
            source.parent.mkdir()
            source.write_text(
                "/// Signs a `ProposedBlock`.\n"
                "pub fn sign_proposed_block() {}\n"
                "/// Adds an `Asset`.\n"
                "pub fn add() {}\n"
            )
            self.assertTrue(
                source_symbol_exists(root, "src/builder.rs", "sign_proposed_block")
            )
            self.assertTrue(source_symbol_exists(root, "src/builder.rs", "add"))

    def test_declaration_shaped_symbols_resolve_exact_identifiers(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "src" / "frame.h"
            source.parent.mkdir()
            source.write_text("struct frame_header { unsigned length; };\n")
            self.assertTrue(source_symbol_exists(root, "src/frame.h", "struct frame_header"))
            self.assertTrue(source_symbol_exists(root, "src/frame.h", "frame_header"))
            self.assertFalse(source_symbol_exists(root, "src/frame.h", "struct frame"))

    def test_unknown_parent_and_cycles_are_rejected(self) -> None:
        value = catalog()
        value["questions"][0]["parent_id"] = "qi-999"
        with self.assertRaisesRegex(ValueError, "unknown parent_id"):
            validate(value)
        value = catalog()
        value["questions"][0]["parent_id"] = "qi-002"
        value["questions"][1]["parent_id"] = "qi-001"
        with self.assertRaisesRegex(ValueError, "cycle"):
            validate(value)

    def test_semantically_duplicate_assumption_is_rejected(self) -> None:
        value = catalog()
        duplicate = "every write path keeps guard 1 in place"
        value["assumptions"][1]["statement"] = duplicate
        value["questions"][1]["assumption_under_test"] = duplicate
        with self.assertRaisesRegex(ValueError, "semantically duplicates"):
            validate(value)

    def test_unique_assumption_may_serve_distinct_questions(self) -> None:
        value = catalog()
        extra = dict(value["questions"][0])
        extra.update({
            "id": "qi-009",
            "slice": "route-1-secondary-surface",
            "question": "Is guard 1 also absent at the secondary mapped enforcement surface?",
        })
        value["questions"].append(extra)
        self.assertIs(validate(value), value)

    def test_unused_assumption_is_rejected(self) -> None:
        value = catalog()
        value["questions"][-1]["assumption_id"] = "as-007"
        value["questions"][-1]["assumption_under_test"] = value["assumptions"][6]["statement"]
        with self.assertRaisesRegex(ValueError, "not decomposed into any question: as-008"):
            validate(value)

    def test_duplicate_detection_preserves_authorization_role_order(self) -> None:
        value = catalog()
        value["questions"][0]["question"] = "Can Alice revoke Bob's role?"
        value["questions"][1]["question"] = "Can Bob revoke Alice's role?"
        validate(value)

    def test_mechanism_aliases_collapse(self) -> None:
        self.assertEqual(normalize_mechanism_id("rounding"), "math.precision.rounding")
        self.assertEqual(normalize_mechanism_id("rounding-error"), "math.precision.rounding")
        self.assertEqual(normalize_mechanism_id("precision loss"), "math.precision.rounding")

    def test_mechanism_normalization_is_idempotent_over_format_variants(self) -> None:
        expected = "authorization.readonly.update.guard"
        variants = (
            "Authorization ReadOnly Update Guard",
            "authorization-readonly-update-guard",
            "authorization.readonly.update.guard",
            " AUTHORIZATION__READONLY__UPDATE__GUARD ",
        )
        for value in variants:
            with self.subTest(value=value):
                normalized = normalize_mechanism_id(value)
                self.assertEqual(normalized, expected)
                self.assertEqual(normalize_mechanism_id(normalized), normalized)

    def test_catalog_canonicalizes_model_mechanism_labels(self) -> None:
        value = catalog()
        value["assumptions"][0]["mechanism_id"] = "Authorization ReadOnly Update Guard"
        validated = validate(value)
        self.assertEqual(
            validated["assumptions"][0]["mechanism_id"],
            "authorization.readonly.update.guard",
        )

    def test_uncovered_surface_requires_structured_deferral(self) -> None:
        value = catalog()
        value["surface_map"].append({
            "id": "surface-002", "path": "src/other.py", "symbol": "",
            "kind": "trust_boundary", "critical": True, "meta_question_refs": ["mq-001"],
        })
        with self.assertRaisesRegex(ValueError, "surface-002:mq-001"):
            validate(value)
        value["deferred"].append(deferral("dq-001", [], surface="surface-002"))
        validate(value)
        self.assertTrue(build_coverage_matrix(value)["complete"])

    def test_history_question_requires_basis(self) -> None:
        value = catalog()
        value["questions"][0]["id"] = "qh-001"
        value["questions"][0]["track"] = "history_informed"
        with self.assertRaisesRegex(ValueError, "history_basis"):
            validate(value)

    def test_meta_question_needs_an_absence_question(self) -> None:
        value = catalog()
        for question in value["questions"]:
            question["question_kind"] = "bypass"
        with self.assertRaisesRegex(ValueError, "absence-kind"):
            validate(value)

    def test_unknown_meta_question_ref_is_rejected(self) -> None:
        value = catalog()
        value["questions"][0]["meta_question_ref"] = "mq-999"
        with self.assertRaisesRegex(ValueError, "meta_question_ref"):
            validate(value)

    def test_variant_kind_requires_history_track(self) -> None:
        value = catalog()
        value["questions"][5]["question_kind"] = "variant"
        with self.assertRaisesRegex(ValueError, "variant questions must use"):
            validate(value)

    def test_absence_kind_requires_independent_track(self) -> None:
        value = catalog()
        question = value["questions"][0]
        question["id"] = "qh-001"
        question["track"] = "history_informed"
        question["history_basis"] = ["hist-001: prior fix omitted the guard"]
        with self.assertRaisesRegex(ValueError, "absence questions must use the independent"):
            validate(value)

    def test_meta_question_without_any_serving_question_is_rejected(self) -> None:
        value = catalog()
        value["protocol_breaking_questions"].append({
            "id": "mq-002",
            "question": "Can a caller mint value from nothing?",
            "invariant": "Value is only created by sanctioned issuance.",
            "source_basis": [{"path": "src/app.py", "symbol": "handler_1"}],
        })
        with self.assertRaisesRegex(ValueError, "mq-002 has no question serving it"):
            validate(value)

    def test_log_is_jsonl_and_human_readable(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "question-log.jsonl"
            append_question_event((path,), {
                "event": "generated", "question_id": "qi-001",
                "question": "What binds the value?",
            })
            parsed = json.loads(path.read_text())
            self.assertEqual(parsed["question_id"], "qi-001")
            self.assertIn("What binds the value?", render_question_log(path))

    def test_question_program_records_typed_base_and_derived_events(self) -> None:
        value = catalog()
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "question-log.jsonl"
            QuestionProgram.record_event(
                paths=(path,), catalog=value,
                event={"event": "generated", "question_id": "qi-001"},
            )
            QuestionProgram.record_event(
                paths=(path,), catalog=value,
                event={
                    "event": "followup_dispatched",
                    "question_id": "qi-001:subtle",
                    "parent_id": "qi-001",
                },
            )
            events = [json.loads(line) for line in path.read_text().splitlines()]
            self.assertEqual([item["event"] for item in events], [
                "generated", "followup_dispatched",
            ])

    def test_question_program_rejects_unknown_or_malformed_event_ids(self) -> None:
        value = catalog()
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "question-log.jsonl"
            bad_events = (
                {"event": "generated", "question_id": "qi-999"},
                {
                    "event": "followup_dispatched",
                    "question_id": "qi-001:invented",
                    "parent_id": "qi-001",
                },
                {
                    "event": "followup_skipped",
                    "question_id": "qi-001:subtle",
                    "parent_id": "qi-999",
                },
            )
            for event in bad_events:
                with self.subTest(event=event), self.assertRaises(ValueError):
                    QuestionProgram.record_event(paths=(path,), catalog=value, event=event)
            self.assertFalse(path.exists())


class SelectionCoverageTests(unittest.TestCase):
    def test_typed_scheduler_is_deterministic_and_accounts_for_every_question(self) -> None:
        value = catalog()
        first = QuestionProgram.schedule(catalog=value, lane_count=5)
        second = QuestionProgram.schedule(catalog=value, lane_count=5)
        self.assertEqual(first, second)
        self.assertEqual(len(first["lanes"]), 5)
        selected = {question_id for lane in first["lanes"] for question_id in lane}
        deferred = {
            question_id
            for item in first["deferred"]
            for question_id in item["question_ids"]
        }
        self.assertFalse(selected & deferred)
        self.assertEqual(
            selected | deferred,
            {str(item["id"]) for item in value["questions"]},
        )
        self.assertTrue(first["coverage"]["complete"])

    def test_scheduler_uses_spare_lanes_for_distinct_enforcement_symbols(self) -> None:
        value = catalog()
        # The first four questions are higher-ranked absence variants of the same
        # enforcement function. A later bypass question reaches a distinct
        # enforcement function and must survive the fixed budget.
        for question in value["questions"][1:4]:
            question["enforcement_points"][0]["symbol"] = "handler_1"

        schedule = QuestionProgram.schedule(catalog=value, lane_count=5)
        selected = {question_id for lane in schedule["lanes"] for question_id in lane}

        self.assertIn("qi-001", selected)
        self.assertIn("qi-005", selected)
        self.assertNotIn("qi-002", selected)
        self.assertEqual(len(selected), 5)

    def test_scheduler_preserves_symbol_diversity_within_each_meta_invariant(self) -> None:
        value = catalog()
        value["protocol_breaking_questions"].append({
            "id": "mq-002",
            "question": "Can a caller mutate a second protected object?",
            "invariant": "The second protected object changes only under authority.",
            "source_basis": [{"path": "src/app.py", "symbol": "handler_5"}],
        })
        value["surface_map"][0]["meta_question_refs"].append("mq-002")
        for index in range(1, 4):
            value["questions"][index]["enforcement_points"][0]["symbol"] = "handler_1"
        for index in range(5, 8):
            value["questions"][index]["meta_question_ref"] = "mq-002"
            value["assumptions"][index]["meta_question_ref"] = "mq-002"
            value["questions"][index]["enforcement_points"][0]["symbol"] = "handler_5"
        value["questions"][5]["question_kind"] = "absence"

        schedule = QuestionProgram.schedule(catalog=value, lane_count=5)
        selected = {question_id for lane in schedule["lanes"] for question_id in lane}

        # qi-006 covers handler_5 for mq-002. It must not suppress qi-005,
        # which covers that distinct enforcement identity for mq-001.
        self.assertIn("qi-005", selected)
        self.assertIn("qi-006", selected)
        self.assertEqual(len(selected), 5)

    def test_fault_injected_scheduler_drop_is_rejected(self) -> None:
        value = catalog()
        schedule = QuestionProgram.schedule(catalog=value, lane_count=5)
        dropped = schedule["lanes"][0].pop(0)
        selected = {
            question_id for lane in schedule["lanes"] for question_id in lane
        }
        with self.assertRaisesRegex(ValueError, "unselected generated question"):
            QuestionProgram.validate_selection(
                catalog=value,
                selected_question_ids=selected,
                deferrals=[
                    item for item in schedule["deferred"]
                    if dropped not in item["question_ids"]
                ],
            )

    def test_all_selected_questions_cover_plan(self) -> None:
        value = catalog()
        report = QuestionProgram.validate_selection(
            catalog=value, selected_question_ids={q["id"] for q in value["questions"]},
            deferrals=[],
        )
        self.assertTrue(report["complete"])
        self.assertEqual(report["meta_coverage"][0]["status"], "covered")
        self.assertEqual(len(report["cells"][0]["assumptions"]), 8)
        self.assertEqual(len(report["cells"][0]["enforcement_points"]), 8)

    def test_plan_cannot_drop_entire_meta_question(self) -> None:
        with self.assertRaisesRegex(ValueError, "selection must contain"):
            QuestionProgram.validate_selection(
                catalog=catalog(), selected_question_ids=set(), deferrals=[],
            )

    def test_absence_questions_need_selection_or_explicit_deferral(self) -> None:
        value = catalog()
        selected = {f"qi-{index:03d}" for index in range(5, 9)}
        with self.assertRaisesRegex(ValueError, "selected serving and absence"):
            QuestionProgram.validate_selection(
                catalog=value, selected_question_ids=selected, deferrals=[],
            )
        deferred = [f"qi-{index:03d}" for index in range(1, 5)]
        report = QuestionProgram.validate_selection(
            catalog=value, selected_question_ids=selected,
            deferrals=[deferral("dq-001", deferred)],
        )
        self.assertEqual(report["meta_coverage"][0]["status"], "deferred")

    def test_plan_surface_coverage_is_checked(self) -> None:
        value = catalog()
        value["surface_map"].append({
            "id": "surface-002", "path": "src/other.py", "symbol": "",
            "kind": "trust_boundary", "critical": True, "meta_question_refs": ["mq-001"],
        })
        moved = value["questions"][7]
        moved["surface_id"] = "surface-002"
        moved["enforcement_points"][0]["path"] = "src/other.py"
        validate(value)
        selected = {q["id"] for q in value["questions"][:7]}
        with self.assertRaisesRegex(ValueError, "surface-002:mq-001"):
            QuestionProgram.validate_selection(
                catalog=value, selected_question_ids=selected, deferrals=[],
            )
        with self.assertRaisesRegex(ValueError, "deferred explicitly by ID: qi-008"):
            QuestionProgram.validate_selection(
                catalog=value, selected_question_ids=selected,
                deferrals=[deferral("dq-001", [], surface="surface-002")],
            )
        report = QuestionProgram.validate_selection(
            catalog=value, selected_question_ids=selected,
            deferrals=[deferral("dq-001", ["qi-008"], surface="surface-002")],
        )
        self.assertTrue(report["complete"])

    def test_controller_compiles_planner_omissions_and_catalog_deferrals(self) -> None:
        value = catalog()
        value["surface_map"].append({
            "id": "surface-002", "path": "src/other.py", "symbol": "",
            "kind": "trust_boundary", "critical": True,
            "meta_question_refs": ["mq-001"],
        })
        value["deferred"] = [deferral("dq-001", [], surface="surface-002")]
        validate(value)
        selected = {f"qi-{index:03d}" for index in range(5, 9)}
        compiled = QuestionProgram.deferrals_for_selection(
            catalog=value, selected_question_ids=selected,
        )
        report = QuestionProgram.validate_selection(
            catalog=value, selected_question_ids=selected, deferrals=compiled,
        )
        self.assertTrue(report["complete"])
        self.assertEqual(report["deferred_question_ids"], [
            "qi-001", "qi-002", "qi-003", "qi-004",
        ])
        self.assertTrue(any(
            "surface-002" in item["affected_surfaces"] for item in compiled
        ))


class QuestionProgramTests(unittest.TestCase):
    def test_deep_profile_allows_twenty_distinct_meta_invariants(self) -> None:
        value = meta_document(catalog())
        value["profile"] = "deep"
        value["protocol_breaking_questions"] = [
            {
                "id": f"mq-{index:03d}",
                "question": f"Can attacker path {index} break protocol survival property {index}?",
                "invariant": f"Protocol survival property {index} always holds.",
                "source_basis": [{"path": "src/app.py", "symbol": "handler_1"}],
            }
            for index in range(1, 21)
        ]
        validated = validate_meta_document(
            value, mode="deep", include_paths={"src/app.py"},
            path_exists=lambda path: path == "src/app.py",
            symbol_exists=lambda path, symbol: symbol == "handler_1",
        )
        self.assertEqual(len(validated["protocol_breaking_questions"]), 20)

    def test_balanced_profile_rejects_more_than_five_meta_invariants(self) -> None:
        value = meta_document(catalog())
        template = value["protocol_breaking_questions"][0]
        value["protocol_breaking_questions"] = [
            {
                **template,
                "id": f"mq-{index:03d}",
                "question": f"Can attacker path {index} break balanced survival property {index}?",
                "invariant": f"Balanced survival property {index} always holds.",
            }
            for index in range(1, 7)
        ]
        with self.assertRaisesRegex(ValueError, "1 through 5 entries for profile 'balanced'"):
            validate_meta_document(
                value, mode="balanced", include_paths={"src/app.py"},
                path_exists=lambda path: path == "src/app.py",
                symbol_exists=lambda path, symbol: symbol == "handler_1",
            )

    def test_controller_composes_compact_decomposer_fragment(self) -> None:
        value = catalog()
        meta = meta_document(value)
        fragment = {
            "schema_version": 1,
            "surface_assignments": [{
                "surface_id": item["id"],
                "meta_question_refs": item["meta_question_refs"],
            } for item in value["surface_map"]],
            "assumptions": value["assumptions"],
            "questions": value["questions"],
            "deferred": value["deferred"],
        }
        composed = compose_decomposer_catalog(
            fragment, meta_document=meta, mapped_surfaces=value["surface_map"],
        )
        self.assertEqual(composed, value)

    def test_controller_derives_noncritical_question_applicability(self) -> None:
        value = catalog()
        mapped = copy.deepcopy(value["surface_map"])
        mapped[0]["critical"] = False
        mapped[0]["meta_question_refs"] = []
        fragment = {
            "schema_version": 1,
            "surface_assignments": [],
            "assumptions": value["assumptions"],
            "questions": value["questions"],
            "deferred": value["deferred"],
        }
        composed = compose_decomposer_catalog(
            fragment, meta_document=meta_document(value), mapped_surfaces=mapped,
        )
        self.assertFalse(composed["surface_map"][0]["critical"])
        self.assertEqual(composed["surface_map"][0]["meta_question_refs"], ["mq-001"])
        self.assertIs(validate(composed), composed)
        self.assertEqual(build_coverage_matrix(composed)["cells"], [])

    def test_compact_decomposer_cannot_omit_or_duplicate_a_surface(self) -> None:
        value = catalog()
        fragment = {
            "schema_version": 1,
            "surface_assignments": [],
            "assumptions": value["assumptions"],
            "questions": value["questions"],
            "deferred": value["deferred"],
        }
        with self.assertRaisesRegex(ValueError, "omitted surface assignments"):
            compose_decomposer_catalog(
                fragment, meta_document=meta_document(value),
                mapped_surfaces=value["surface_map"],
            )

    def test_critic_keeps_claim_eligibility_out_of_meta_invariants(self) -> None:
        value = catalog()
        prompt = question_critic_prompt(
            manifest={"name": "demo", "scope": {"include": ["src/app.py"]}},
            workspace="/tmp/demo", adapter_context="generic",
            meta_document=meta_document(value), mapped_surfaces=value["surface_map"],
        )
        normalized = " ".join(prompt.split())
        self.assertIn("downstream ClaimProgram promotion gates", normalized)
        self.assertIn("Do not require a separate invariant or question", normalized)
        self.assertIn("missing source enforcement point remains source-answerable", normalized)
        self.assertIn("do not turn a survival-level invariant into a mechanism invariant", normalized)
        self.assertIn("own independent protocol-fatal path", normalized)

    def test_decomposer_separates_missing_mechanism_from_claim_gates(self) -> None:
        value = catalog()
        prompt = question_decomposer_prompt(
            manifest={"name": "demo", "scope": {"include": ["src/app.py"]}},
            mode="balanced", workspace="/tmp/demo", adapter_context="generic",
            meta_document=meta_document(value), mapped_surfaces=value["surface_map"],
        )
        normalized = " ".join(prompt.split())
        self.assertIn("tests the missing mechanism", normalized)
        self.assertIn("let later typed claim gates decide attacker control", normalized)
        self.assertIn("Do not bake those claim gates", normalized)

    def test_revision_prompt_compiles_critic_issue_codes_to_actions(self) -> None:
        value = catalog()
        critique = {
            "schema_version": 1,
            "verdict": "fail",
            "issues": [{
                "code": "overlapping_invariant", "question_id": "mq-001",
                "reason": "It duplicates another survival property.",
            }],
            "omitted_invariants": [],
        }
        prompt = question_architect_revision_prompt(
            manifest={"name": "demo", "scope": {"include": ["src/app.py"]}},
            mode="balanced", workspace="/tmp/demo", adapter_context="generic",
            meta_document=meta_document(value), critique=critique,
        )
        normalized = " ".join(prompt.split())
        self.assertIn("mq-001 (overlapping_invariant)", normalized)
        self.assertIn("remove the separate overlapping question", normalized)
        self.assertIn("Do not increase the question count", normalized)

    def test_worker_prompt_keeps_absence_outcome_independent_of_claim_gates(self) -> None:
        value = catalog()
        task = {
            "id": "ef-001", "title": "absence", "goal": "test a missing guard",
            "kind": "invariant_violation", "anchor": {"type": "synthetic", "text": ""},
            "surface": "src/app.py", "scope_paths": ["src/app.py"],
            "focus": "authorization", "questions": [value["questions"][0]["question"]],
            "question_ids": ["qi-001"], "invariants": ["authority is conserved"],
            "attacker": value["attacker_model"],
        }
        prompt = huntctl.attack_agent_initial_prompt(
            task,
            {
                "name": "demo", "scope": {"include": ["src/app.py"]},
                "authorization": {"source_url": "local://demo"},
                "repository": {"commit": "1" * 40},
            },
            workspace="/tmp/demo",
        )
        self.assertIn("For an absence-kind question", prompt)
        self.assertIn("do not use them to falsify the missing mechanism", prompt)
        self.assertIn(
            "Never combine non-contiguous lines as `path:12,22`",
            " ".join(prompt.split()),
        )

    def test_schema_error_gets_one_bounded_phase_correction(self) -> None:
        value = catalog()
        phases = []

        def run_phase(phase: str, prompt: str) -> dict:
            phases.append(phase)
            if phase == "architect":
                invalid = meta_document(value)
                invalid["questions"] = []
                return invalid
            if phase == "architect_validation_correction":
                self.assertIn("deterministic schema validator", prompt)
                return meta_document(value)
            if phase == "critic":
                return {
                    "schema_version": 1, "verdict": "pass",
                    "issues": [], "omitted_invariants": [],
                }
            self.assertIn("Do not call a missing local check a bypass", prompt)
            return copy.deepcopy(value)

        program = QuestionProgram(
            mode="balanced", include_paths={"src/app.py"},
            mapped_surfaces=value["surface_map"],
        )
        generated = program.generate(
            manifest={"name": "demo", "scope": {"include": ["src/app.py"]}},
            workspace="/tmp/demo", adapter_context="generic", run_phase=run_phase,
        )
        self.assertTrue(generated.accepted)
        self.assertEqual(phases, [
            "architect", "architect_validation_correction", "critic", "decomposer",
        ])

    def test_decomposer_gets_three_bounded_corrections_for_distinct_errors(self) -> None:
        value = catalog()
        phases = []

        def run_phase(phase: str, prompt: str) -> object:
            phases.append(phase)
            if phase == "architect":
                return meta_document(value)
            if phase == "critic":
                return {
                    "schema_version": 1, "verdict": "pass",
                    "issues": [], "omitted_invariants": [],
                }
            if phase == "decomposer":
                return '{"schema_version":2'
            if phase == "decomposer_validation_correction":
                invalid = copy.deepcopy(value)
                invalid["surface_map"][0]["meta_question_refs"] = []
                return invalid
            if phase == "decomposer_validation_correction_2":
                self.assertIn("meta_question_refs must be a non-empty", prompt)
                invalid = copy.deepcopy(value)
                invalid["questions"][0]["id"] = "bad-id"
                return invalid
            if phase == "decomposer_validation_correction_3":
                self.assertIn("id is invalid or duplicated", prompt)
                return copy.deepcopy(value)
            self.fail(f"unexpected phase {phase}")

        program = QuestionProgram(
            mode="balanced", include_paths={"src/app.py"},
            mapped_surfaces=value["surface_map"],
        )
        generated = program.generate(
            manifest={"name": "demo", "scope": {"include": ["src/app.py"]}},
            workspace="/tmp/demo", adapter_context="generic", run_phase=run_phase,
        )

        self.assertTrue(generated.accepted)
        self.assertEqual(phases, [
            "architect", "critic", "decomposer",
            "decomposer_validation_correction",
            "decomposer_validation_correction_2",
            "decomposer_validation_correction_3",
        ])

    def test_architect_gets_second_correction_for_distinct_validator_errors(self) -> None:
        value = catalog()
        phases = []

        def run_phase(phase: str, prompt: str) -> object:
            phases.append(phase)
            if phase == "architect":
                return '{"schema_version":1'
            if phase == "architect_validation_correction":
                invalid = meta_document(value)
                invalid["questions"] = []
                return invalid
            if phase == "architect_validation_correction_2":
                self.assertIn("meta document fields", prompt)
                return meta_document(value)
            if phase == "critic":
                return {
                    "schema_version": 1, "verdict": "pass",
                    "issues": [], "omitted_invariants": [],
                }
            return copy.deepcopy(value)

        program = QuestionProgram(
            mode="balanced", include_paths={"src/app.py"},
            mapped_surfaces=value["surface_map"],
        )
        generated = program.generate(
            manifest={"name": "demo", "scope": {"include": ["src/app.py"]}},
            workspace="/tmp/demo", adapter_context="generic", run_phase=run_phase,
        )

        self.assertTrue(generated.accepted)
        self.assertEqual(phases, [
            "architect", "architect_validation_correction",
            "architect_validation_correction_2", "critic", "decomposer",
        ])

    def test_architect_correction_budget_is_bounded_at_three(self) -> None:
        value = catalog()
        phases = []

        def run_phase(phase: str, prompt: str) -> object:
            phases.append(phase)
            if phase == "architect":
                return "not json"
            if phase == "architect_validation_correction":
                invalid = meta_document(value)
                invalid["questions"] = []
                return invalid
            if phase == "architect_validation_correction_2":
                invalid = meta_document(value)
                invalid["profile"] = "deep"
                return invalid
            if phase == "architect_validation_correction_3":
                self.assertIn("meta document profile must be", prompt)
                return meta_document(value)
            if phase == "critic":
                return {
                    "schema_version": 1, "verdict": "pass",
                    "issues": [], "omitted_invariants": [],
                }
            return copy.deepcopy(value)

        program = QuestionProgram(
            mode="balanced", include_paths={"src/app.py"},
            mapped_surfaces=value["surface_map"],
        )
        generated = program.generate(
            manifest={"name": "demo", "scope": {"include": ["src/app.py"]}},
            workspace="/tmp/demo", adapter_context="generic", run_phase=run_phase,
        )

        self.assertTrue(generated.accepted)
        self.assertEqual(phases[:4], [
            "architect", "architect_validation_correction",
            "architect_validation_correction_2", "architect_validation_correction_3",
        ])

    def test_three_phase_generation_critic_then_decomposer(self) -> None:
        value = catalog()
        phases = []

        def run_phase(phase: str, prompt: str) -> dict:
            phases.append(phase)
            if phase == "architect":
                self.assertIn("Generate ONLY protocol survival invariants", prompt)
                return meta_document(value)
            if phase == "critic":
                return {
                    "schema_version": 1, "verdict": "pass",
                    "issues": [], "omitted_invariants": [],
                }
            return copy.deepcopy(value)

        program = QuestionProgram(
            mode="balanced", include_paths={"src/app.py"},
            mapped_surfaces=value["surface_map"],
        )
        generated = program.generate(
            manifest={"name": "demo", "scope": {"include": ["src/app.py"]}},
            workspace="/tmp/demo", adapter_context="generic", run_phase=run_phase,
        )
        self.assertEqual(phases, ["architect", "critic", "decomposer"])
        self.assertTrue(generated.accepted)
        self.assertIs(generated.require_accepted(), generated.catalog)

    def test_critic_rejection_gets_one_fresh_revision_and_final_review(self) -> None:
        value = catalog()
        phases = []

        def run_phase(phase: str, prompt: str) -> dict:
            phases.append(phase)
            if phase in {"architect", "architect_revision"}:
                return meta_document(value)
            if phase == "critic":
                return {
                    "schema_version": 1, "verdict": "fail",
                    "issues": [{
                        "code": "unanswerable", "question_id": "mq-001",
                        "reason": "The answer depends on implementation outside mapped scope.",
                    }],
                    "omitted_invariants": [],
                }
            if phase == "critic_final":
                return {
                    "schema_version": 1, "verdict": "pass",
                    "issues": [], "omitted_invariants": [],
                }
            return copy.deepcopy(value)

        program = QuestionProgram(
            mode="balanced", include_paths={"src/app.py"},
            mapped_surfaces=value["surface_map"],
        )
        generated = program.generate(
            manifest={"name": "demo", "scope": {"include": ["src/app.py"]}},
            workspace="/tmp/demo", adapter_context="generic", run_phase=run_phase,
        )
        self.assertEqual(
            phases,
            ["architect", "critic", "architect_revision", "critic_final", "decomposer"],
        )
        self.assertTrue(generated.accepted)

    def test_critic_rejection_stops_after_six_bounded_revisions(self) -> None:
        value = catalog()
        phases = []

        def run_phase(phase: str, prompt: str) -> dict:
            phases.append(phase)
            if phase.startswith("architect"):
                return meta_document(value)
            return {
                "schema_version": 1, "verdict": "fail",
                "issues": [{
                    "code": "unanswerable", "question_id": "mq-001",
                    "reason": "The mapped source still cannot answer the question.",
                }],
                "omitted_invariants": [],
            }

        program = QuestionProgram(
            mode="balanced", include_paths={"src/app.py"},
            mapped_surfaces=value["surface_map"],
        )
        with self.assertRaisesRegex(ValueError, "six-times-revised"):
            program.generate(
                manifest={"name": "demo", "scope": {"include": ["src/app.py"]}},
                workspace="/tmp/demo", adapter_context="generic", run_phase=run_phase,
            )
        self.assertEqual(phases, [
            "architect", "critic", "architect_revision", "critic_final",
            "architect_revision_2", "critic_final_2",
            "architect_revision_3", "critic_final_3",
            "architect_revision_4", "critic_final_4",
            "architect_revision_5", "critic_final_5",
            "architect_revision_6", "critic_final_6",
        ])

    def test_architect_cannot_emit_catalog_fields(self) -> None:
        value = catalog()

        def run_phase(phase: str, prompt: str) -> dict:
            meta = meta_document(value)
            meta["questions"] = value["questions"]
            return meta

        program = QuestionProgram(
            mode="balanced", include_paths={"src/app.py"}, mapped_surfaces=value["surface_map"],
        )
        with self.assertRaisesRegex(ValueError, "meta document fields"):
            program.generate(
                manifest={"scope": {"include": ["src/app.py"]}}, workspace="/tmp/demo",
                adapter_context="generic", run_phase=run_phase,
            )

    def test_decomposer_cannot_change_architect_meta(self) -> None:
        value = catalog()

        def run_phase(phase: str, prompt: str) -> dict:
            if phase == "architect":
                return meta_document(value)
            if phase == "critic":
                return {
                    "schema_version": 1, "verdict": "pass",
                    "issues": [], "omitted_invariants": [],
                }
            changed = copy.deepcopy(value)
            changed["protocol_breaking_questions"][0]["invariant"] = "A different invariant."
            return changed

        program = QuestionProgram(
            mode="balanced", include_paths={"src/app.py"}, mapped_surfaces=value["surface_map"],
        )
        generated = program.generate(
            manifest={"scope": {"include": ["src/app.py"]}}, workspace="/tmp/demo",
            adapter_context="generic", run_phase=run_phase,
        )
        self.assertEqual(
            generated.catalog["protocol_breaking_questions"],
            value["protocol_breaking_questions"],
        )


class CriticOmissionRuleTests(unittest.TestCase):
    """An omitted invariant must name an attacker path and a written security outcome."""

    def setUp(self) -> None:
        self.value = catalog()
        self.meta = meta_document(self.value)

    @staticmethod
    def omission(**overrides: object) -> dict:
        item = {
            "invariant": "Caller-supplied input never writes outside the returned result.",
            "source_basis": ["src/app.py:handler_1"],
            "attacker_path": "untrusted request body -> src/app.py:handler_1 -> shared state",
            "outcome": "invalid_state_acceptance",
            "reason": "The handler writes untrusted keys into process-wide state.",
        }
        item.update(overrides)
        return item

    def critique(self, *omitted: dict, verdict: str = "fail") -> dict:
        return {
            "schema_version": 1, "verdict": verdict,
            "issues": [], "omitted_invariants": list(omitted),
        }

    def check(self, critique: dict) -> dict:
        return validate_question_critique(
            critique, meta_document=self.meta, include_paths={"src/app.py"},
        )

    def test_prompt_states_rule_and_every_written_outcome(self) -> None:
        prompt = question_critic_prompt(
            manifest={"name": "demo", "scope": {"include": ["src/app.py"]}},
            workspace="/tmp/demo", adapter_context="generic",
            meta_document=self.meta, mapped_surfaces=self.value["surface_map"],
        )
        normalized = " ".join(prompt.split())
        self.assertIn("Report an omitted invariant only when you can state both", normalized)
        self.assertIn('"attacker_path"', prompt)
        self.assertIn('"outcome"', prompt)
        for outcome in SECURITY_OUTCOMES:
            self.assertIn(outcome, prompt)
        self.assertIn("is a correctness property, not an omitted invariant", normalized)
        self.assertIn("even when mapped source can answer it", normalized)
        self.assertIn("a retained meta question already serves", normalized)
        self.assertIn("Omissions that meet this rule remain fatal", normalized)

    def test_qualifying_omission_is_accepted_and_fails_the_document(self) -> None:
        accepted = self.check(self.critique(self.omission()))
        self.assertEqual(accepted["verdict"], "fail")
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            self.check(self.critique(self.omission(), verdict="pass"))

    def test_omission_without_attacker_path_and_outcome_is_rejected(self) -> None:
        legacy = self.omission()
        del legacy["attacker_path"], legacy["outcome"]
        with self.assertRaisesRegex(ValueError, "exactly invariant, source_basis, attacker_path"):
            self.check(self.critique(legacy))

    def test_outcome_outside_written_classes_is_rejected(self) -> None:
        for outcome in ("api_behavior_mismatch", "correctness", "", None):
            with self.subTest(outcome=outcome), self.assertRaisesRegex(
                ValueError, "outside the documented security contract",
            ):
                self.check(self.critique(self.omission(outcome=outcome)))

    def test_blank_attacker_path_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "attacker_path must be a non-empty string"):
            self.check(self.critique(self.omission(attacker_path="  ")))

    def test_unmapped_source_basis_is_still_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "must cite mapped source"):
            self.check(self.critique(self.omission(source_basis=["src/other.py:helper"])))

    def test_nonqualifying_omission_gets_one_correction_then_decomposer_runs(self) -> None:
        phases = []
        prompts = {}

        def run_phase(phase: str, prompt: str) -> dict:
            phases.append(phase)
            prompts[phase] = prompt
            if phase == "architect":
                return copy.deepcopy(self.meta)
            if phase == "critic":
                return self.critique(self.omission(outcome="api_behavior_mismatch"))
            if phase == "critic_validation_correction":
                return self.critique(verdict="pass")
            return copy.deepcopy(self.value)

        program = QuestionProgram(
            mode="balanced", include_paths={"src/app.py"},
            mapped_surfaces=self.value["surface_map"],
        )
        generated = program.generate(
            manifest={"name": "demo", "scope": {"include": ["src/app.py"]}},
            workspace="/tmp/demo", adapter_context="generic", run_phase=run_phase,
        )
        self.assertEqual(
            phases, ["architect", "critic", "critic_validation_correction", "decomposer"],
        )
        self.assertIn(
            "outside the documented security contract",
            prompts["critic_validation_correction"],
        )
        self.assertTrue(generated.accepted)

    def test_qualifying_omission_still_forces_revision_with_its_path(self) -> None:
        phases = []
        prompts = {}

        def run_phase(phase: str, prompt: str) -> dict:
            phases.append(phase)
            prompts[phase] = prompt
            if phase.startswith("architect"):
                return copy.deepcopy(self.meta)
            if phase == "critic":
                return self.critique(self.omission())
            if phase == "critic_final":
                return self.critique(verdict="pass")
            return copy.deepcopy(self.value)

        program = QuestionProgram(
            mode="balanced", include_paths={"src/app.py"},
            mapped_surfaces=self.value["surface_map"],
        )
        program.generate(
            manifest={"name": "demo", "scope": {"include": ["src/app.py"]}},
            workspace="/tmp/demo", adapter_context="generic", run_phase=run_phase,
        )
        self.assertEqual(
            phases,
            ["architect", "critic", "architect_revision", "critic_final", "decomposer"],
        )
        self.assertIn("untrusted request body -> src/app.py:handler_1", prompts["architect_revision"])
        self.assertIn("omitted invariants: add only a distinct survival property",
                      prompts["architect_revision"])


class AdaptiveFollowupTests(unittest.TestCase):
    def test_receipt_lines_must_exist_in_source(self) -> None:
        value = catalog()
        initial = worker_result(value)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "src" / "app.py"
            source.parent.mkdir()
            source.write_text("\n".join(f"def handler_{index}(): pass" for index in range(1, 21)))
            initial["question_receipts"][0]["source_locations"][0]["lines"] = "999-1000"
            initial["question_receipts"][0]["blocking_evidence"] = [
                "src/app.py:999 the guard rejects the request"
            ]
            with self.assertRaisesRegex(ValueError, "outside src/app.py"):
                QuestionProgram.validate_outcome(
                    result=initial, catalog=value,
                    question_ids={q["id"] for q in value["questions"]}, source_root=root,
                )
    def test_balanced_stops_only_with_complete_evidence_receipts(self) -> None:
        value = catalog()
        initial = worker_result(value)
        # Free-text labels and gaps cannot shrink or expand the evidence-based budget.
        initial["tested_mechanisms"] = ["rounding", "rounding-error", "precision loss"]
        initial["coverage_gaps"] = ["worker claims a gap"]
        normalized = QuestionProgram.validate_outcome(
            result=initial, catalog=value, question_ids={q["id"] for q in value["questions"]},
        )
        subtle, other, reason = adaptive_followups(
            mode="balanced", initial=normalized, catalog=value,
            question_ids={q["id"] for q in value["questions"]},
        )
        self.assertFalse(subtle)
        self.assertFalse(other)
        self.assertIn("source-backed falsification", reason)
        self.assertEqual(normalized["tested_mechanisms"], ["authorization.guard"])

    def test_normalized_receipts_revalidate_idempotently(self) -> None:
        value = catalog()
        question_ids = {q["id"] for q in value["questions"]}
        normalized = QuestionProgram.validate_outcome(
            result=worker_result(value), catalog=value, question_ids=question_ids,
        )
        again = QuestionProgram.validate_outcome(
            result=normalized, catalog=value, question_ids=question_ids,
        )
        self.assertIs(again, normalized)

    def test_disjoint_source_ranges_are_split_and_each_validated(self) -> None:
        value = catalog()
        initial = worker_result(value)
        initial["question_receipts"][0]["source_locations"][0]["lines"] = "1-2, 4-5"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "src" / "app.py"
            source.parent.mkdir()
            source.write_text("\n".join(f"def handler_{index}(): pass" for index in range(1, 21)))
            normalized = QuestionProgram.validate_outcome(
                result=initial, catalog=value,
                question_ids={q["id"] for q in value["questions"]}, source_root=root,
            )
        lines = [
            item["lines"]
            for item in normalized["question_receipts"][0]["source_locations"]
        ]
        self.assertEqual(lines[:2], ["1-2", "4-5"])

    def test_surviving_receipt_must_examine_every_enforcement_point(self) -> None:
        value = catalog()
        initial = worker_result(value, surviving=True)
        initial["question_receipts"][0]["source_locations"][0]["symbol"] = "handler_2"
        with self.assertRaisesRegex(ValueError, "outcome=surviving requires examination"):
            QuestionProgram.validate_outcome(
                result=initial, catalog=value, question_ids={q["id"] for q in value["questions"]},
            )

    def test_falsified_receipt_requires_blocking_evidence(self) -> None:
        value = catalog()
        initial = worker_result(value)
        initial["question_receipts"][0]["blocking_evidence"] = []
        with self.assertRaisesRegex(ValueError, "requires blocking evidence"):
            QuestionProgram.validate_outcome(
                result=initial, catalog=value, question_ids={q["id"] for q in value["questions"]},
            )

    def test_bare_path_is_not_blocking_evidence(self) -> None:
        value = catalog()
        initial = worker_result(value)
        initial["question_receipts"][0]["blocking_evidence"] = ["src/app.py:"]
        with self.assertRaisesRegex(ValueError, "line/range, and observation"):
            QuestionProgram.validate_outcome(
                result=initial, catalog=value, question_ids={q["id"] for q in value["questions"]},
            )

    def test_balanced_continues_for_evidence_backed_survivor(self) -> None:
        value = catalog()
        initial = QuestionProgram.validate_outcome(
            result=worker_result(value, surviving=True), catalog=value,
            question_ids={q["id"] for q in value["questions"]},
        )
        subtle, _, reason = adaptive_followups(
            mode="balanced", initial=initial, catalog=value,
            question_ids={q["id"] for q in value["questions"]},
        )
        self.assertTrue(subtle)
        self.assertIn("qi-001", reason)

    def test_candidate_notes_are_not_promoted_to_source_evidence(self) -> None:
        value = catalog()
        initial = worker_result(value, surviving=True)
        initial["candidates"][0]["evidence"].append("middleware behavior was not mapped")
        normalized = QuestionProgram.validate_outcome(
            result=initial, catalog=value,
            question_ids={q["id"] for q in value["questions"]},
        )
        self.assertEqual(normalized["candidates"][0]["evidence"], [
            "src/app.py:10 write lacks guard 1",
        ])
        self.assertIn("not evidence", normalized["coverage_gaps"][0])

    def test_candidate_with_only_free_text_evidence_is_rejected(self) -> None:
        value = catalog()
        initial = worker_result(value, surviving=True)
        initial["candidates"][0]["evidence"] = ["middleware behavior was not mapped"]
        with self.assertRaisesRegex(ValueError, "require source evidence"):
            QuestionProgram.validate_outcome(
                result=initial, catalog=value,
                question_ids={q["id"] for q in value["questions"]},
            )

    def test_deep_always_runs_followups(self) -> None:
        value = catalog()
        initial = worker_result(value)
        self.assertEqual(
            adaptive_followups(
                mode="deep", initial=initial, catalog=value,
                question_ids={q["id"] for q in value["questions"]},
            )[:2],
            (True, True),
        )
        self.assertTrue(skipped_pass("subtle", "reason")["adaptive_skip"])


class QuestionRoleRoutingTests(unittest.TestCase):
    def test_all_reconciliation_phases_use_independent_runners_and_receipts(self) -> None:
        value = catalog()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            artifacts = root / "artifacts"
            artifacts.mkdir()
            audit_output = root / "audit-output"
            audit_output.mkdir()
            (audit_output / "COMPONENTS.md").write_text("# Components\n")
            (audit_output / "THREAT_MODEL.md").write_text("# Threat model\n")
            source = root / "src" / "app.py"
            source.parent.mkdir()
            source.write_text("\n".join(
                f"def handler_{index}():\n    pass" for index in range(1, 9)
            ))
            manifest = {
                "schema_version": 1,
                "name": "question-role-fixture",
                "chain": "generic",
                "adapter": "generic-source",
                "scope": {"include": ["src/app.py"], "exclude": []},
                "build": {"expected_framework": "generic"},
            }
            runners = {
                "question-architect": object(),
                "question-decomposer": object(),
                "question-critic": object(),
            }
            seen: list[tuple[str, object, tuple[str, ...]]] = []

            def blueprint_obligations() -> list[dict]:
                blueprint = json.loads(
                    (artifacts / "question-framework" / "blueprint.json").read_text()
                )
                return blueprint["obligations"]

            def fake_agent_prompt(**kwargs):
                report_path = Path(kwargs["report_path"])
                phase = report_path.parent.name
                seen.append((phase, kwargs["runner"], tuple(kwargs["skills"])))
                if phase.startswith("architect"):
                    self.assertIn("blueprint_coverage", kwargs["prompt"])
                    payload = {
                        **meta_document(value),
                        "blueprint_coverage": [{
                            "obligation_id": item["id"], "status": "covered",
                            "meta_question_refs": ["mq-001"],
                            "reason": "The survival invariant is the one this route breaks.",
                            "source_basis": [],
                        } for item in blueprint_obligations()],
                    }
                elif phase.startswith("critic"):
                    payload = {
                        "schema_version": 1,
                        "verdict": "pass" if phase == "critic_final_6" else "fail",
                        "issues": [] if phase == "critic_final_6" else [{
                            "code": "unanswerable", "question_id": "mq-001",
                            "reason": "Exercise the next bounded reconciliation phase.",
                        }],
                        "omitted_invariants": [],
                    }
                else:
                    self.assertIn("obligation_links", kwargs["prompt"])
                    payload = {
                        **value,
                        "obligation_links": [{
                            "obligation_id": item["id"], "question_ids": ["qi-001"],
                        } for item in blueprint_obligations() if item["tier"] == 1],
                    }
                report_path.parent.mkdir(parents=True, exist_ok=True)
                report_path.write_text(json.dumps(payload))
                return {}

            with (
                mock.patch.object(huntctl, "QUESTION_ARCHITECT_RUNNER_ID", "question-architect"),
                mock.patch.object(huntctl, "QUESTION_DECOMPOSER_RUNNER_ID", "question-decomposer"),
                mock.patch.object(huntctl, "QUESTION_CRITIC_RUNNER_ID", "question-critic"),
                mock.patch.object(huntctl, "agent_runner", side_effect=lambda name: runners[name]),
                mock.patch.object(huntctl, "derive_mapped_surfaces", return_value=value["surface_map"]),
                mock.patch.object(huntctl, "run_agent_prompt", side_effect=fake_agent_prompt),
            ):
                generated = huntctl.run_question_framework(
                    manifest=manifest,
                    mode="balanced",
                    repo_dir=root,
                    project_dir=root,
                    artifacts=artifacts,
                    base_env={},
                    channel=object(),
                )

            self.assertEqual(generated, value)
            self.assertEqual(
                [(phase, runner) for phase, runner, _skills in seen],
                [
                    ("architect", runners["question-architect"]),
                    ("critic", runners["question-critic"]),
                    ("architect_revision", runners["question-architect"]),
                    ("critic_final", runners["question-critic"]),
                    ("architect_revision_2", runners["question-architect"]),
                    ("critic_final_2", runners["question-critic"]),
                    ("architect_revision_3", runners["question-architect"]),
                    ("critic_final_3", runners["question-critic"]),
                    ("architect_revision_4", runners["question-architect"]),
                    ("critic_final_4", runners["question-critic"]),
                    ("architect_revision_5", runners["question-architect"]),
                    ("critic_final_5", runners["question-critic"]),
                    ("architect_revision_6", runners["question-architect"]),
                    ("critic_final_6", runners["question-critic"]),
                    ("decomposer", runners["question-decomposer"]),
                ],
            )
            self.assertTrue(
                next(skills for phase, _runner, skills in seen if phase == "architect")
            )
            self.assertEqual(
                next(skills for phase, _runner, skills in seen if phase == "decomposer"),
                (),
            )
            for phase, expected_role, expected_runner in (
                ("architect", "question_architect", "question-architect"),
                ("critic", "question_critic", "question-critic"),
                ("architect_revision_3", "question_architect", "question-architect"),
                ("critic_final_3", "question_critic", "question-critic"),
                ("architect_revision_4", "question_architect", "question-architect"),
                ("critic_final_4", "question_critic", "question-critic"),
                ("architect_revision_5", "question_architect", "question-architect"),
                ("critic_final_5", "question_critic", "question-critic"),
                ("architect_revision_6", "question_architect", "question-architect"),
                ("critic_final_6", "question_critic", "question-critic"),
                ("decomposer", "question_decomposer", "question-decomposer"),
            ):
                phase_receipt = json.loads(
                    (artifacts / "question-framework" / phase / "phase-receipt.json").read_text()
                )
                self.assertEqual(phase_receipt["role"], expected_role)
                self.assertEqual(phase_receipt["runner"], expected_runner)
                self.assertTrue(phase_receipt["provider"])
                self.assertTrue(phase_receipt["model"])
            self.assertEqual(json.loads(
                (artifacts / "question-framework" / "decomposer" / "phase-receipt.json").read_text()
            )["skills"], [])
            receipt = json.loads(
                (artifacts / "question-framework" / "receipt.json").read_text()
            )
            self.assertEqual(receipt["architect_runner"], "question-architect")
            self.assertEqual(receipt["decomposer_runner"], "question-decomposer")
            self.assertEqual(receipt["critic_runner"], "question-critic")
            # The deterministic blueprint adds artifacts but no model phase or runner.
            self.assertTrue(receipt["blueprint"]["enabled"])
            self.assertTrue(receipt["blueprint"]["generic_fallback"])
            self.assertEqual(
                receipt["blueprint"]["dispositions"]["covered"],
                receipt["blueprint"]["obligation_count"],
            )
            coverage = json.loads(
                (artifacts / "question-framework" / "blueprint-coverage.json").read_text()
            )
            self.assertTrue(all(
                row["question_ids"] == ["qi-001"]
                for row in coverage["obligations"] if row["tier"] == 1
            ))
            self.assertIn(
                "Disposition: **covered**",
                (audit_output / "QUESTION_BLUEPRINT.md").read_text(),
            )


class HistoryTests(unittest.TestCase):
    def test_history_requires_https_primary_locator(self) -> None:
        value = {
            "schema_version": 1, "status": "completed",
            "repository": "https://github.com/example/project",
            "items": [{
                "id": "hist-001", "title": "Old authorization issue",
                "identifier": "CVE-2026-0001", "summary": "A route omitted an authorization check.",
                "affected_surface": "HTTP route", "security_property": "Authorization precedes mutation.",
                "fix_summary": "Added the shared guard.",
                "source_urls": ["http://example.invalid/advisory"],
            }],
            "queries": [], "limitations": [],
        }
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            validate_question_history(value, repository="https://github.com/example/project")


if __name__ == "__main__":
    unittest.main()

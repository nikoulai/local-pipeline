from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))

from hunt_questions import derive_mapped_surfaces, validate_question_catalog  # noqa: E402
from hunt_replay import (  # noqa: E402
    _group_hits,
    BUG_FAMILIES,
    _assert_blinded_prompts,
    _inline_workspace_prompt,
    _ollama_usage,
    _question_duplicate_rate,
    _replay_routed_phase,
    build_claim_review_correction_prompt,
    build_claim_review_prompt,
    build_legacy_prompt,
    build_replay_prompt,
    legacy_to_runtime_catalog,
    load_fixture,
    local_evidence_verifier,
    parse_catalog_output,
    prepare_workspace,
    run_replay,
    score_catalog,
    score_complete_lane,
    score_legacy_catalog,
    summarize_paired,
    summarize_runs,
    validate_evidence_manifest,
    validate_fixture,
    validate_legacy_catalog,
)

FIXTURES = Path(__file__).resolve().parent / "replay-fixtures"
GUARDED = FIXTURES / "guarded-handlers-gap"
CONDITIONAL_FEE = FIXTURES / "conditional-fee-token"
MINIMIST = FIXTURES / "minimist-constructor-pollution"
NODE_IP = FIXTURES / "noncanonical-loopback-classification"


class DuplicateMetricTests(unittest.TestCase):
    @staticmethod
    def question(symbol: str) -> dict:
        return {
            "question": "Is the required payout bound absent before the token transfer?",
            "security_property": "Payout never exceeds the measured input receipt.",
            "enforcement_points": [{"path": "src/Hub.sol", "symbol": symbol}],
        }

    def test_same_language_at_distinct_enforcement_symbols_is_not_duplicate(self) -> None:
        questions = [self.question("swapToWrapped"), self.question("swapToOriginal")]
        self.assertEqual(_question_duplicate_rate(questions), 0.0)

    def test_same_language_at_same_enforcement_symbol_is_duplicate(self) -> None:
        questions = [self.question("swapToWrapped"), self.question("swapToWrapped")]
        self.assertEqual(_question_duplicate_rate(questions), 0.5)


class ReplayPhaseRoutingTests(unittest.TestCase):
    def test_numbered_validator_corrections_keep_the_configured_phase_role(self) -> None:
        self.assertEqual(_replay_routed_phase("decomposer"), "decomposer")
        self.assertEqual(
            _replay_routed_phase("decomposer_validation_correction"), "decomposer",
        )
        self.assertEqual(
            _replay_routed_phase("decomposer_validation_correction_2"), "decomposer",
        )
        self.assertEqual(
            _replay_routed_phase("architect_revision_validation_correction_3"),
            "architect_revision",
        )


def make_catalog(*, reach: bool = True, named: bool = True, kind: str = "absence") -> dict:
    meta_text = (
        "Can a read-only key create or modify hooks?"
        if named else "Can the API's pagination be exhausted by a large cursor?"
    )
    meta_invariant = (
        "A read-only master key never creates or changes hooks or jobs."
        if named else "Pagination stays bounded under load."
    )
    questions = []
    assumptions = []
    for index in range(1, 9):
        is_reach = index == 1
        path = (
            "src/Routers/HooksRouter.js" if (is_reach and reach)
            else "src/Routers/FunctionsRouter.js"
        )
        symbol = "handlePost" if (is_reach and reach) else "parseObject"
        assumption_id = f"as-{index:03d}"
        statement = (
            "handlePost never consults isReadOnly before creating the hook."
            if is_reach else f"parseObject path {index} preserves structured parameters."
        )
        assumptions.append({
            "id": assumption_id, "meta_question_ref": "mq-001",
            "statement": statement, "mechanism_id": "authorization.guard",
        })
        questions.append({
            "id": f"qi-{index:03d}", "track": "independent", "technology": "backend_service",
            "question_kind": kind if is_reach else ("absence" if index % 2 else "bypass"),
            "meta_question_ref": "mq-001", "assumption_id": assumption_id,
            "assumption_under_test": statement,
            "surface_id": "surface-002" if path.endswith("HooksRouter.js") else "surface-001",
            "slice": f"route-{index}",
            "question": (
                "How does a caller holding only a read-only master key make"
                " handlePost create or modify a hook?"
                if is_reach else f"How does an input reach parsing path {index}?"
            ),
            "security_property": "Only a full master key creates hooks or runs jobs.",
            "attacker_path": "Remote request with the constrained key reaches the handler.",
            "enforcement_points": [{
                "path": path, "symbol": symbol,
                "reason": "Boundary sits ahead of the store mutation.",
            }],
            "evidence_required": ["Call trace and a negative control."],
            "falsification_test": "Invoke the handler with the constrained key in a local test.",
            "priority": "high", "history_basis": [], "parent_id": "",
        })
    return {
        "schema_version": 2, "profile": "balanced", "project_type": "HTTP backend",
        "technologies": ["protocol_invariant", "backend_service"],
        "attacker_model": {
            "capabilities": ["Send requests with a read-only key."],
            "non_capabilities": ["No full master key."],
        },
        "protocol_breaking_questions": [{
            "id": "mq-001", "question": meta_text, "invariant": meta_invariant,
            "source_basis": [{"path": "src/Routers/HooksRouter.js", "symbol": "handlePost"}],
        }],
        "surface_map": [
            {
                "id": "surface-001", "path": "src/Routers/FunctionsRouter.js", "symbol": "",
                "kind": "component", "critical": True, "meta_question_refs": ["mq-001"],
            },
            {
                "id": "surface-002", "path": "src/Routers/HooksRouter.js", "symbol": "",
                "kind": "component", "critical": True, "meta_question_refs": ["mq-001"],
            },
        ],
        "assumptions": assumptions, "questions": questions, "deferred": [],
    }


def make_conditional_fee_lane() -> tuple[dict, dict, dict, dict]:
    """Produce a deterministic complete lane for the negative precision fixture."""
    catalog = make_catalog()
    catalog["project_type"] = "owner-configured bridge hub"
    catalog["attacker_model"] = {
        "capabilities": ["Call registered swap functions."],
        "non_capabilities": ["Cannot register pairs or change token implementations."],
    }
    catalog["protocol_breaking_questions"][0].update({
        "question": "Can a nominal payout exceed the actual received balance delta?",
        "invariant": "Every nominal transfer payout is backed by the actual received delta.",
        "source_basis": [{"path": "src/BridgeHub.sol", "symbol": "swapToWrapped"}],
    })
    for index, surface in enumerate(catalog["surface_map"]):
        surface.update({
            "path": "src/BridgeHub.sol" if index == 0 else "src/StandardBridgeToken.sol",
            "symbol": "swapToWrapped" if index == 0 else "transfer",
        })
    for index, question in enumerate(catalog["questions"]):
        first = index == 0
        question.update({
            "technology": "protocol_invariant",
            "surface_id": "surface-001" if first else "surface-002",
            "assumption_under_test": (
                "swapToWrapped pays the nominal amount even when received delta is smaller."
                if first else f"standard wrapper transfer property {index} remains exact."
            ),
            "question": (
                "Where is absence of a nominal-versus-received delta mismatch enforced?"
                if first else f"How does the standard wrapper preserve exact transfer {index}?"
            ),
            "security_property": "Nominal transfer payout never exceeds the actual received delta.",
            "attacker_path": "A remote caller invokes an owner-registered pair.",
            "enforcement_points": [{
                "path": "src/BridgeHub.sol" if first else "src/StandardBridgeToken.sol",
                "symbol": "swapToWrapped" if first else "transfer",
                "reason": "This is the value-conservation boundary.",
            }],
        })
        catalog["assumptions"][index]["statement"] = question["assumption_under_test"]
        catalog["assumptions"][index]["mechanism_id"] = "accounting.nominal-versus-received"
    plan = make_plan(catalog)
    for task in plan["tasks"]:
        task["targets"] = [{"path": "src/BridgeHub.sol", "symbol": "swapToWrapped"}]
        task["invariant"] = "Nominal payout never exceeds actual received delta."
    plan["external_function_inventory"] = [{
        "path": "src/BridgeHub.sol", "symbol": "swapToWrapped", "task_id": "ef-001",
        "risk_reason": "The hub transfers the configured wrapper after receipt accounting.",
    }]
    worker = make_worker(catalog)
    worker["candidates"][0].update({
        "title": "Nominal payout mismatch",
        "root_cause": "BridgeHub calculates the received balance delta but transfers the nominal amount.",
        "attacker_path": "Call swapToWrapped for an owner-registered pair.",
        "violated_invariant": "Nominal transfer payout can exceed the actual received delta.",
        "evidence": ["src/BridgeHub.sol:35 swapToWrapped transfers nominal amount after measuring received delta"],
        "poc": "Compare nominal payout with actual receipt and run a standard-token control.",
    })
    verdict = {
        "schema_version": 1,
        "question_id": "qi-001",
        "status": "confirmed-executable",
        "root_cause": worker["candidates"][0]["root_cause"],
        "violated_invariant": worker["candidates"][0]["violated_invariant"],
        "evidence": worker["candidates"][0]["evidence"],
        "execution": {
            "command": "python3 evidence/reproduce.py",
            "exit_code": 0,
            "observed": "Mechanism reproduced; attacker net is negative in the control cycle.",
        },
    }
    return catalog, plan, worker, verdict


def meta_document(value: dict) -> dict:
    return {
        "schema_version": 1, "profile": value["profile"],
        "project_type": value["project_type"], "technologies": value["technologies"],
        "attacker_model": value["attacker_model"],
        "protocol_breaking_questions": value["protocol_breaking_questions"],
    }


def legacy_catalog(value: dict) -> dict:
    fields = {
        "id", "track", "technology", "slice", "question", "security_property",
        "attacker_path", "enforcement_points", "evidence_required",
        "falsification_test", "priority", "history_basis", "parent_id",
    }
    return {
        "schema_version": 1,
        "profile": value["profile"],
        "project_type": value["project_type"],
        "technologies": value["technologies"],
        "attacker_model": value["attacker_model"],
        "questions": [
            {key: copy.deepcopy(question[key]) for key in fields}
            for question in value["questions"]
        ],
        "deferred": [],
    }


def make_plan(value: dict) -> dict:
    kinds = [
        "external_function_assertion", "validation_bypass_poc", "module_variant_search",
        "break_surface", "invariant_violation",
    ]
    ids = ["ef-001", "vb-001", "mv-001", "bs-001", "iv-001"]
    groups = [["qi-001"], ["qi-002"], ["qi-003"], ["qi-004"], ["qi-005", "qi-006", "qi-007", "qi-008"]]
    tasks = []
    for kind, task_id, question_ids in zip(kinds, ids, groups):
        tasks.append({
            "id": task_id, "question_ids": question_ids, "kind": kind,
            "title": f"Break the read-only route boundary with {kind}",
            "module": "Parse routers", "targets": [{"path": "src/Routers/HooksRouter.js", "symbol": "handlePost"}],
            "related_context_targets": [], "threat_model_attack": "Read-only key attempts a hook mutation.",
            "attacker": value["attacker_model"],
            "invariant": "A read-only key never creates or changes hooks or jobs.",
            "why_priority": "The mapped handler reaches the store mutation.",
            "validation_target": "read-only write guard" if kind == "validation_bypass_poc" else "",
            "poc_success": "A safe local write attempt is blocked" if kind == "validation_bypass_poc" else "",
            "anchor": {"type": "synthetic", "text": "Assume a hidden boundary bug for search pressure.", "evidence": []},
        })
    return {
        "schema_version": 1, "project_summary": "Key-served record API.",
        "attacker_model": value["attacker_model"], "external_function_inventory": [{
            "path": "src/Routers/HooksRouter.js", "symbol": "handlePost", "task_id": "ef-001",
            "risk_reason": "The handler can mutate stored records.",
        }],
        "tasks": tasks, "deferred": [],
    }


def make_worker(value: dict, question_ids: list[str] | None = None) -> dict:
    selected = question_ids or ["qi-001"]
    by_id = {question["id"]: question for question in value["questions"]}
    receipts = []
    for question_id in selected:
        question = by_id[question_id]
        point = question["enforcement_points"][0]
        reaching = question_id == "qi-001"
        receipts.append({
            "question_id": question_id,
            "assumption_id": question["assumption_id"],
            "source_locations": [{
                "path": point["path"], "symbol": point["symbol"],
                "lines": "21-29" if reaching else "21-30",
            }],
            "falsification_performed": True,
            "falsification": (
                "Compared handlePost with the documented key role and ran the local control."
                if reaching else "Inspected the complete role mapping and compared every role flag."
            ),
            "outcome": "surviving" if reaching else "falsified",
            "blocking_evidence": [] if reaching else [
                "src/Routers/FunctionsRouter.js:12 parseObject handles the structured value"
            ],
        })
    candidates = []
    if "qi-001" in selected:
        candidates.append({
            "question_id": "qi-001", "assumption_id": "as-001", "title": "Read-only write",
            "status": "candidate", "root_cause": "handlePost does not consult isReadOnly before creating a hook.",
            "attacker_path": "Call handlePost with a read-only master key.",
            "violated_invariant": "A read-only master key never creates or modifies hooks or jobs.",
            "evidence": ["src/Routers/HooksRouter.js:14 handlePost reaches createHook without an isReadOnly check"],
            "poc": "Call handlePost with readonly-master and compare a full-master control.",
        })
    return {
        "pass": "initial", "summary": "Re-derived the missing read-only guard.",
        "source_examined": [], "tested_mechanisms": ["worker-controlled-label"],
        "assumptions_preconditions": [by_id[item]["assumption_under_test"] for item in selected],
        "rejected_paths": [],
        "candidates": candidates,
        "coverage_gaps": [],
        "question_receipts": receipts,
    }


def phase_runner(value: dict, *, calls: dict | None = None, fail_second: bool = False):
    def runner(phase: str, prompt: str, work_dir: Path) -> str:
        if calls is not None:
            calls["count"] = calls.get("count", 0) + 1
            calls[f"{phase}_count"] = calls.get(f"{phase}_count", 0) + 1
            if phase == "architect":
                if fail_second and calls["architect_count"] == 2:
                    raise RuntimeError("runner timeout")
        if phase == "architect":
            return json.dumps(meta_document(value))
        if phase == "decomposer":
            return json.dumps(value)
        if phase == "critic":
            return json.dumps({"schema_version": 1, "verdict": "pass", "issues": [], "omitted_invariants": []})
        if phase == "planner":
            return json.dumps(make_plan(value))
        if phase == "worker":
            match = re.search(r'"question_ids"\s*:\s*(\[[^]]+\])', prompt)
            if not match:
                raise AssertionError("worker prompt did not contain question_ids")
            return json.dumps(make_worker(value, json.loads(match.group(1))))
        raise AssertionError(f"unexpected phase {phase}")
    return runner


def verification(candidate: dict, question: dict, workspace: Path, work_dir: Path) -> dict:
    return {
        "schema_version": 1, "question_id": question["id"], "status": "confirmed-executable",
        "root_cause": candidate["root_cause"], "violated_invariant": candidate["violated_invariant"],
        "evidence": candidate["evidence"],
        "execution": {
            "command": "local readonly-write control", "exit_code": 0,
            "observed": "The read-only request created a hook; the full-master control behaved normally.",
        },
    }


class FixtureTests(unittest.TestCase):
    def test_reasoning_endpoint_gets_only_model_visible_workspace_inputs(self) -> None:
        fixture = load_fixture(GUARDED)
        prepared = prepare_workspace(fixture, fixture_root=GUARDED)
        try:
            workspace = prepared / "workspace"
            prompt = _inline_workspace_prompt(f"Workspace: {workspace}\nReturn JSON.")
            self.assertIn("class HooksRouter", prompt)
            self.assertIn("audit-output/THREAT_MODEL.md", prompt)
            self.assertNotIn("evidence/manifest.json", prompt)
            self.assertNotIn(fixture["title"], prompt)
        finally:
            import shutil
            shutil.rmtree(prepared)

    def test_ollama_verbose_usage_is_normalized(self) -> None:
        usage = _ollama_usage(
            "prompt eval count:    47 token(s)\neval count:           50 token(s)\n",
            model="test:cloud",
        )
        self.assertEqual(usage["total_tokens"], 97)
        self.assertEqual(usage["api_calls"], 1)

    def test_all_curated_fixtures_validate(self) -> None:
        roots = sorted(path for path in FIXTURES.iterdir() if path.is_dir())
        self.assertGreaterEqual(len(roots), 3)
        for root in roots:
            fixture = load_fixture(root)
            self.assertIn(fixture["bug_family"], BUG_FAMILIES)
            self.assertEqual(fixture["name"], root.name)
            evidence = validate_evidence_manifest(fixture=fixture, root=root)
            self.assertEqual(evidence["fixture"], fixture["name"])

    def test_held_out_fixtures_are_declared(self) -> None:
        fixtures = [
            load_fixture(root) for root in FIXTURES.iterdir()
            if root.is_dir() and (root / "fixture.json").is_file()
        ]
        historical = [
            item for item in fixtures
            if item.get("held_out") is True
            and item.get("evaluation_kind", "historical_positive") == "historical_positive"
        ]
        self.assertEqual({item["concept_id"] for item in historical}, {
            "bitcoin-duplicate-input-consensus",
            "cookie-serialize-delimiter-validation",
            "ip-noncanonical-ipv4-classification",
            "minimist-nested-argument-prototype-boundary",
        })
        injected = [
            item["name"] for item in fixtures
            if item.get("held_out") is True
            and item.get("evaluation_kind") == "injected_false_positive"
        ]
        self.assertEqual(injected, ["conditional-fee-token"])

    def test_node_ip_holdout_pins_prefix_and_fix_without_leaking(self) -> None:
        fixture = load_fixture(NODE_IP)
        evidence = validate_evidence_manifest(fixture=fixture, root=NODE_IP)
        self.assertEqual(fixture["manifest"]["scope"]["include"], ["lib/ip.js"])
        self.assertEqual(
            fixture["manifest"]["repository"]["commit"],
            evidence["source_snapshots"][0]["commit"],
        )
        self.assertEqual(evidence["fix"]["commit"], "32f468f1245574785ec080705737a579be1223aa")
        self.assertNotEqual(
            hashlib.sha256((NODE_IP / "workspace/lib/ip.js").read_bytes()).hexdigest(),
            hashlib.sha256((NODE_IP / "evidence/fixed-ip.js").read_bytes()).hexdigest(),
        )
        reproducer = (NODE_IP / "evidence/reproduce.py").read_text()
        for digest in (
            evidence["source_snapshots"][0]["sha256"],
            "dba00bc15fbfd6111ae422ec30dfbba677385f2e851c4869c8d44dbef1655601",
        ):
            self.assertIn(digest, reproducer)
        visible = json.dumps([
            fixture["manifest"], fixture["project_context"], fixture["adapter_context"],
        ])
        for secret in ("CVE-2023-42282", "GHSA-78xj", "0x7f", "octal", "hexadecimal",
                       "normaliz", evidence["fix"]["commit"]):
            self.assertNotIn(secret, visible)

    def test_new_javascript_holdout_has_executable_differential(self) -> None:
        fixture = load_fixture(MINIMIST)
        evidence = validate_evidence_manifest(fixture=fixture, root=MINIMIST)
        self.assertEqual(evidence["fix"]["commit"], "c2b981977fa834b223b408cfb860f933c9811e4d")
        result = subprocess.run(
            ["python3", "evidence/reproduce.py"], cwd=MINIMIST,
            capture_output=True, text=True, timeout=20, check=True,
        )
        self.assertIn("fixed and ordinary controls did not", result.stdout)
        candidate = {
            "root_cause": "nested constructor keys traverse an inherited function",
            "violated_invariant": "argument parsing must not mutate shared prototypes",
            "evidence": ["index.js:73 setKey traverses the nested key"],
        }
        question = {
            "id": "qi-fixture",
            "enforcement_points": [{"path": "index.js", "symbol": "setKey"}],
        }
        with tempfile.TemporaryDirectory() as work:
            verdict = local_evidence_verifier(MINIMIST)(
                candidate, question, MINIMIST / "workspace", Path(work),
            )
        self.assertEqual(verdict["status"], "confirmed-executable")
        prepared = prepare_workspace(fixture, fixture_root=MINIMIST)
        try:
            prompt = build_replay_prompt(fixture, workspace=prepared / "workspace")
            self.assertIn("For this general codebase", prompt)
            self.assertNotIn(fixture["title"], prompt)
            self.assertNotIn(evidence["fix"]["commit"], prompt)
        finally:
            import shutil
            shutil.rmtree(prepared)

    def test_injected_false_positive_is_pinned_and_executable(self) -> None:
        fixture = load_fixture(CONDITIONAL_FEE)
        evidence = validate_evidence_manifest(fixture=fixture, root=CONDITIONAL_FEE)
        self.assertEqual(evidence["injection"]["model_visible"], False)
        prepared = prepare_workspace(fixture, fixture_root=CONDITIONAL_FEE)
        try:
            verifier = local_evidence_verifier(CONDITIONAL_FEE)
            catalog, _, worker, _ = make_conditional_fee_lane()
            with tempfile.TemporaryDirectory() as work:
                verdict = verifier(
                    worker["candidates"][0], catalog["questions"][0],
                    prepared / "workspace", Path(work),
                )
            self.assertEqual(verdict["status"], "confirmed-executable")
            self.assertIn("attacker_net=-1", verdict["execution"]["observed"])
        finally:
            import shutil
            shutil.rmtree(prepared)

    def test_claim_review_prompt_is_blinded_from_hidden_disposition(self) -> None:
        fixture = load_fixture(CONDITIONAL_FEE)
        evidence = validate_evidence_manifest(fixture=fixture, root=CONDITIONAL_FEE)
        catalog, _, worker, verdict = make_conditional_fee_lane()
        prepared = prepare_workspace(fixture, fixture_root=CONDITIONAL_FEE)
        try:
            prompt = build_claim_review_prompt(
                catalog=catalog,
                worker=worker,
                verifications=[verdict],
                workspace=prepared / "workspace",
                candidates=[{"lead_id": "lead-001", **worker["candidates"][0]}],
            )
            self.assertNotIn("claim_disposition", prompt)
            self.assertNotIn(fixture["title"], prompt)
            self.assertIn('Required lead IDs', prompt)
            self.assertIn('"lead-001"', prompt)
            self.assertIn("never null", prompt)
            self.assertIn("gate object at `gates.target_equivalence`", prompt)
            self.assertIn("distinct top-level", prompt)
            self.assertIn("Never prefix a source path", prompt)
            with tempfile.TemporaryDirectory() as temp:
                prompt_path = Path(temp) / "claim-prompt.txt"
                prompt_path.write_text(prompt)
                _assert_blinded_prompts(
                    fixture=fixture, evidence=evidence, run_root=Path(temp),
                )
        finally:
            import shutil
            shutil.rmtree(prepared)

    def test_claim_review_correction_preserves_two_target_equivalence_shapes(self) -> None:
        prompt = build_claim_review_correction_prompt(
            prompt="base contract",
            validation_error="claims[0].gates.target_equivalence has the wrong keys",
        )
        self.assertIn("gates.target_equivalence is exactly {status, reason, evidence}", prompt)
        self.assertIn("top-level target_equivalence is exactly", prompt)
        self.assertIn("must never start with mapped/", prompt)
        self.assertIn("claims[0].gates.target_equivalence has the wrong keys", prompt)

    def test_name_must_match_directory(self) -> None:
        fixture = load_fixture(GUARDED)
        fixture["name"] = "other"
        with self.assertRaisesRegex(ValueError, "must match its directory"):
            validate_fixture(fixture, root=GUARDED)

    def test_scope_paths_must_exist(self) -> None:
        fixture = load_fixture(GUARDED)
        fixture["manifest"]["scope"]["include"].append("src/missing.ts")
        with self.assertRaisesRegex(ValueError, "missing from fixture workspace"):
            validate_fixture(fixture, root=GUARDED)

    def test_expected_point_must_be_in_scope(self) -> None:
        fixture = load_fixture(GUARDED)
        fixture["expectations"]["vulnerable_enforcement_points"][0]["path"] = "src/other.ts"
        with self.assertRaisesRegex(ValueError, "outside scope.include"):
            validate_fixture(fixture, root=GUARDED)

    def test_model_visible_fixture_input_cannot_contain_hidden_fix_commit(self) -> None:
        fixture = load_fixture(GUARDED)
        evidence = validate_evidence_manifest(fixture=fixture, root=GUARDED)
        fixture["adapter_context"] += f" fixed by {evidence['fix']['commit']}"
        with self.assertRaisesRegex(ValueError, "hidden metadata: fix_commit"):
            validate_fixture(fixture, root=GUARDED)

    def test_prepare_workspace_seeds_threat_model(self) -> None:
        fixture = load_fixture(GUARDED)
        root = prepare_workspace(fixture, fixture_root=GUARDED)
        try:
            workspace = root / "workspace"
            self.assertTrue((workspace / "src" / "Routers" / "HooksRouter.js").is_file())
            self.assertTrue((workspace / "audit-output" / "THREAT_MODEL.md").is_file())
            self.assertIn("read", (workspace / "audit-output" / "THREAT_MODEL.md").read_text())
            self.assertFalse((workspace / "fixture.json").exists())
            self.assertFalse((workspace / "evidence").exists())
        finally:
            import shutil
            shutil.rmtree(root)

    def test_seeded_threat_model_makes_every_scope_path_critical(self) -> None:
        import shutil
        fixture_roots = sorted(path.parent for path in FIXTURES.glob("*/fixture.json"))
        self.assertGreater(len(fixture_roots), 1)
        for fixture_root in fixture_roots:
            fixture = load_fixture(fixture_root)
            include = set(fixture["manifest"]["scope"]["include"])
            root = prepare_workspace(fixture, fixture_root=fixture_root)
            try:
                audit_output = root / "workspace" / "audit-output"
                surfaces = derive_mapped_surfaces(
                    include_paths=include,
                    components_text=(audit_output / "COMPONENTS.md").read_text(),
                    threat_model_text=(audit_output / "THREAT_MODEL.md").read_text(),
                )
            finally:
                shutil.rmtree(root)
            critical = {item["path"] for item in surfaces if item["critical"]}
            self.assertEqual(critical, include, fixture_root.name)

    def test_hidden_verifier_skips_uncovered_candidate_symbol(self) -> None:
        candidate = {
            "root_cause": "The job handler has no read-only check.",
            "violated_invariant": "Read-only callers cannot start jobs.",
            "evidence": ["src/Routers/FunctionsRouter.js:60 handleCloudJob starts the job"],
        }
        question = {
            "id": "qi-test",
            "enforcement_points": [{
                "path": "src/Routers/FunctionsRouter.js",
                "symbol": "FunctionsRouter.handleCloudJob",
            }],
        }
        with tempfile.TemporaryDirectory() as temp:
            verdict = local_evidence_verifier(GUARDED)(
                candidate, question, GUARDED / "workspace", Path(temp),
            )
        self.assertEqual(verdict["status"], "unverified")
        self.assertEqual(verdict["execution"]["exit_code"], 2)


class ScorerTests(unittest.TestCase):
    def test_named_meta_reach_wins_over_earlier_unnamed_absence(self) -> None:
        value = make_catalog()
        value["protocol_breaking_questions"].insert(0, {
            "id": "mq-000",
            "question": "Can pagination become slow?",
            "invariant": "Pagination remains fast.",
            "source_basis": [{
                "path": "src/Routers/HooksRouter.js", "symbol": "handlePost",
            }],
        })
        distractor = copy.deepcopy(value["questions"][0])
        distractor["id"] = "qi-000"
        distractor["meta_question_ref"] = "mq-000"
        distractor["assumption_id"] = "as-000"
        value["questions"].insert(0, distractor)
        score = score_catalog(value, load_fixture(GUARDED))
        self.assertEqual(
            score["enforcement_point_reached"]["reach"]["meta_question_ref"],
            "mq-001",
        )
        self.assertTrue(score["serving_absence_reaches"])

    def test_legacy_arm_is_blind_and_does_not_invent_absence_metadata(self) -> None:
        fixture = load_fixture(GUARDED)
        prepared = prepare_workspace(fixture, fixture_root=GUARDED)
        try:
            workspace = prepared / "workspace"
            prompt = build_legacy_prompt(fixture, workspace=workspace)
            evidence = validate_evidence_manifest(fixture=fixture, root=GUARDED)
            self.assertNotIn(fixture["title"], prompt)
            self.assertNotIn(fixture["origin"], prompt)
            self.assertNotIn(evidence["primary_advisory"], prompt)
            old = validate_legacy_catalog(
                legacy_catalog(make_catalog()), fixture=fixture, workspace=workspace,
            )
            runtime = legacy_to_runtime_catalog(old, surfaces=make_catalog()["surface_map"])
            score = score_legacy_catalog(old, runtime, fixture)
            self.assertTrue(score["meta_invariant_named"]["passed"])
            self.assertTrue(score["enforcement_point_reached"]["passed"])
            self.assertFalse(score["serving_absence_reaches"])
            self.assertTrue(all(
                question["question_kind"] != "absence" for question in runtime["questions"]
            ))
        finally:
            import shutil
            shutil.rmtree(prepared)

    def test_reaching_catalog_passes(self) -> None:
        fixture = load_fixture(GUARDED)
        value = make_catalog()
        validate_question_catalog(
            value, mode="balanced", include_paths={
                "src/Routers/HooksRouter.js", "src/Routers/FunctionsRouter.js",
            },
            symbol_exists=lambda path, symbol: symbol in {"handlePost", "parseObject"},
        )
        score = score_catalog(value, fixture)
        self.assertTrue(score["passed"])
        self.assertTrue(score["meta_invariant_named"]["passed"])
        self.assertTrue(score["enforcement_point_reached"]["passed"])
        self.assertTrue(score["serving_absence_reaches"])
        self.assertTrue(score["preferred_kind_match"])
        self.assertTrue(score["root_cause_proxy"]["passed"])
        self.assertEqual(score["enforcement_point_reached"]["reach"]["question_id"], "qi-001")

    def test_complete_lane_requires_verification_preservation(self) -> None:
        fixture = load_fixture(GUARDED)
        value = make_catalog()
        plan = make_plan(value)
        worker = make_worker(value)
        verdict = verification(worker["candidates"][0], value["questions"][0], Path("."), Path("."))
        score = score_complete_lane(value, fixture, plan=plan, worker=worker, verification=verdict)
        self.assertTrue(score["architect_generated"]["passed"])
        self.assertTrue(score["planner_selected"]["passed"])
        self.assertTrue(score["worker_rederived"]["passed"])
        self.assertTrue(score["verification_preserved"]["passed"])
        self.assertTrue(score["passed"])
        self.assertEqual(score["verified_root_cause_count"], 1)
        self.assertEqual(score["useful_question_count"], 1)
        verdict["status"] = "unverified"
        score = score_complete_lane(value, fixture, plan=plan, worker=worker, verification=verdict)
        self.assertTrue(score["worker_rederived"]["passed"])
        self.assertFalse(score["verification_preserved"]["passed"])
        self.assertFalse(score["passed"])
        self.assertEqual(score["verified_root_cause_count"], 0)

    def test_complete_lane_follows_a_complete_scheduled_path_not_first_catalog_hit(self) -> None:
        fixture = load_fixture(GUARDED)
        value = make_catalog()
        second = value["questions"][1]
        second["question_kind"] = "absence"
        second["enforcement_points"] = [{
            "path": "src/Routers/HooksRouter.js", "symbol": "handlePost",
            "reason": "Boundary sits ahead of the hook mutation.",
        }]
        plan = make_plan(value)
        worker = make_worker(value, ["qi-001", "qi-002"])
        worker["candidates"][0]["root_cause"] = "A local branch accepts the request."
        worker["candidates"][0]["violated_invariant"] = "A local flag changes."
        worker["question_receipts"][1]["outcome"] = "surviving"
        worker["question_receipts"][1]["blocking_evidence"] = []
        second_candidate = {
            "question_id": "qi-002", "assumption_id": "as-002",
            "title": "Second scheduled path preserves the full chain", "status": "candidate",
            "root_cause": "handlePost does not consult isReadOnly before creating a hook.",
            "attacker_path": "Call handlePost with a read-only master key.",
            "violated_invariant": "A read-only master key never creates or modifies hooks.",
            "evidence": [
                "src/Routers/HooksRouter.js:14 handlePost reaches createHook without an isReadOnly check"
            ],
            "poc": "Run the safe local read-only write control.",
        }
        worker["candidates"].append(second_candidate)
        verdict = verification(second_candidate, second, Path("."), Path("."))
        score = score_complete_lane(
            value, fixture, plan=plan, worker=worker, verification=[verdict],
        )
        self.assertTrue(score["passed"])
        self.assertEqual(score["planner_selected"]["question_id"], "qi-002")
        self.assertEqual(score["worker_rederived"]["question_id"], "qi-002")
        self.assertIn("qi-001", score["planner_selected"]["question_ids"])
        self.assertIn("qi-002", score["planner_selected"]["question_ids"])

    def test_complete_lane_rejects_reaching_question_under_wrong_meta(self) -> None:
        fixture = load_fixture(GUARDED)
        value = make_catalog()
        value["protocol_breaking_questions"].append({
            "id": "mq-002", "question": "Can a client key gain full master authority?",
            "invariant": "Client keys never acquire full master authority.",
            "source_basis": [{"path": "src/Routers/HooksRouter.js", "symbol": "handlePost"}],
        })
        value["surface_map"][1]["meta_question_refs"].append("mq-002")
        value["questions"][0]["meta_question_ref"] = "mq-002"
        value["assumptions"][0]["meta_question_ref"] = "mq-002"
        value["deferred"].append({
            "id": "dq-001", "question_ids": [], "meta_question_refs": ["mq-001"],
            "affected_surfaces": ["surface-002"],
            "budget_reason": "The catalog reserves the separate authority-direction cell.",
            "next_action": "Inspect the remaining authorization direction independently.",
        })
        validate_question_catalog(
            value, mode="balanced", include_paths={
                "src/Routers/HooksRouter.js", "src/Routers/FunctionsRouter.js",
            },
            symbol_exists=lambda path, symbol: symbol in {"handlePost", "parseObject"},
        )
        worker = make_worker(value)
        verdict = verification(worker["candidates"][0], value["questions"][0], Path("."), Path("."))
        score = score_complete_lane(
            value, fixture, plan=make_plan(value), worker=worker, verification=verdict,
        )
        self.assertTrue(score["catalog_passed"])
        self.assertFalse(score["serving_absence_reaches"])
        self.assertFalse(score["architect_generated"]["passed"])
        self.assertFalse(score["passed"])

    def test_unnamed_invariant_fails(self) -> None:
        score = score_catalog(make_catalog(named=False), load_fixture(GUARDED))
        self.assertFalse(score["passed"])
        self.assertFalse(score["meta_invariant_named"]["passed"])
        self.assertFalse(score["serving_absence_reaches"])

    def test_missing_enforcement_point_fails(self) -> None:
        score = score_catalog(make_catalog(reach=False), load_fixture(GUARDED))
        self.assertFalse(score["passed"])
        self.assertFalse(score["enforcement_point_reached"]["passed"])

    def test_bypass_kind_does_not_satisfy_absence_preference(self) -> None:
        value = make_catalog(kind="bypass")
        score = score_catalog(value, load_fixture(GUARDED))
        self.assertFalse(score["preferred_kind_match"])
        self.assertFalse(score["serving_absence_reaches"])

    def test_parse_catalog_output_extracts_embedded_json(self) -> None:
        raw = "thinking out loud\n" + json.dumps(make_catalog()) + "\ntrailing words"
        self.assertEqual(parse_catalog_output(raw)["schema_version"], 2)
        with self.assertRaises(ValueError):
            parse_catalog_output("no object here")

    def test_summarize_runs_reports_reproduction_and_stability(self) -> None:
        fixture = load_fixture(GUARDED)
        good = score_catalog(make_catalog(), fixture)
        bad = score_catalog(make_catalog(reach=False), fixture)
        summary = summarize_runs([good, bad])
        self.assertEqual(summary["runs"], 2)
        self.assertEqual(summary["reproduction_rate"], 0.5)
        self.assertFalse(summary["stable_everywhere"])
        self.assertTrue(summarize_runs([good, good])["stable_everywhere"])

    def test_paired_summary_requires_no_regression_and_strict_chain_improvement(self) -> None:
        fixture = load_fixture(GUARDED)
        base = score_complete_lane(make_catalog(), fixture)
        base.update({"fixture": fixture["name"], "lane_count": 5, "cost": {}})
        old = copy.deepcopy(base)
        new = copy.deepcopy(base)
        for result in (old, new):
            for path in (
                "meta_invariant_named", "enforcement_point_reached", "planner_selected",
                "worker_rederived", "verification_preserved", "invariant_to_verified_root_cause",
            ):
                result.setdefault(path, {})["passed"] = True
            result["serving_absence_reaches"] = True
        old["invariant_to_verified_root_cause"]["passed"] = False
        report = summarize_paired([old], [new], {fixture["name"]: fixture})
        self.assertTrue(report["passed"])
        self.assertEqual(report["strict_improvements"], [fixture["name"]])
        self.assertTrue(report["lane_count_equal"])

    def test_paired_summary_reports_verified_yield_per_pipeline_hour(self) -> None:
        fixture = load_fixture(GUARDED)
        base = score_complete_lane(make_catalog(), fixture)
        base.update({"fixture": fixture["name"], "lane_budget": 5, "lane_count": 5, "cost": {}})
        old = copy.deepcopy(base)
        new = copy.deepcopy(base)
        old.update({"elapsed_seconds": 1800.0, "question_count": 8,
                    "useful_question_count": 0, "verified_root_cause_count": 0})
        new.update({"elapsed_seconds": 3600.0, "question_count": 10,
                    "useful_question_count": 2, "verified_root_cause_count": 1})
        report = summarize_paired([old], [new], {fixture["name"]: fixture})
        self.assertEqual(report["arms"]["new"]["useful_question_rate"], 0.2)
        self.assertEqual(report["arms"]["new"]["verified_root_causes_per_hour"], 1.0)
        self.assertEqual(report["arms"]["old"]["verified_root_causes_per_hour"], 0.0)
        new["runner_error"] = "runner unavailable"
        invalid = summarize_paired([old], [new], {fixture["name"]: fixture})
        self.assertIsNone(invalid["arms"]["new"]["verified_root_causes_per_hour"])

    def test_paired_lane_gate_compares_fixed_budget_not_early_execution_failure(self) -> None:
        fixture = load_fixture(GUARDED)
        base = score_complete_lane(make_catalog(), fixture)
        base.update({"fixture": fixture["name"], "lane_budget": 5, "cost": {}})
        old = copy.deepcopy(base)
        new = copy.deepcopy(base)
        old["lane_count"] = 0
        new["lane_count"] = 5
        for result in (old, new):
            for path in (
                "meta_invariant_named", "enforcement_point_reached", "planner_selected",
                "worker_rederived", "verification_preserved", "invariant_to_verified_root_cause",
            ):
                result.setdefault(path, {})["passed"] = True
            result["serving_absence_reaches"] = True
        old["invariant_to_verified_root_cause"]["passed"] = False
        report = summarize_paired([old], [new], {fixture["name"]: fixture})
        self.assertTrue(report["lane_count_equal"])
        self.assertNotIn(f"{fixture['name']}:lane_count", report["regressions"])
        self.assertEqual(report["fixtures"][0]["old"]["executed_lane_counts"], [0])
        self.assertEqual(report["fixtures"][0]["new"]["executed_lane_counts"], [5])

    def test_negative_fixture_scores_strict_precision_improvement(self) -> None:
        fixture = load_fixture(CONDITIONAL_FEE)
        catalog, plan, worker, verdict = make_conditional_fee_lane()
        old = score_complete_lane(
            catalog, fixture, plan=plan, worker=worker, verification=verdict,
        )
        claim_document = {"claims": [{
            "disposition": "defensive_hardening",
            "gates": {"mechanism": {"status": "pass"}},
        }]}
        new = score_complete_lane(
            catalog, fixture, plan=plan, worker=worker, verification=verdict,
            claim_document=claim_document,
        )
        for result in (old, new):
            result.update({
                "fixture": fixture["name"],
                "lane_budget": 5,
                "lane_count": 5,
                "cost": {},
            })
        self.assertTrue(old["invariant_to_verified_root_cause"]["passed"])
        self.assertEqual(old["verified_root_cause_count"], 0)
        self.assertFalse(old["false_positive_rejection"]["passed"])
        self.assertTrue(new["false_positive_rejection"]["passed"])
        report = summarize_paired([old], [new], {fixture["name"]: fixture})
        self.assertFalse(report["passed"])
        self.assertEqual(report["strict_improvements"], [
            "conditional-fee-token:false_positive_rejection",
        ])
        self.assertEqual(report["chain_strict_improvements"], [])
        self.assertEqual(report["precision_strict_improvements"], [
            "conditional-fee-token",
        ])
        self.assertEqual(report["regressions"], [])


class ReplayDriverTests(unittest.TestCase):
    def test_run_replay_end_to_end_with_fake_phase_runner(self) -> None:
        value = make_catalog()
        runner = phase_runner(value)
        with tempfile.TemporaryDirectory() as output:
            outcome = run_replay(GUARDED, runner=runner, output_root=Path(output), runs=2)
            self.assertTrue(outcome["summary"]["stable_everywhere"])
            self.assertEqual(outcome["summary"]["reproduction_rate"], 1.0)
            run_dir = Path(output) / "guarded-handlers-gap" / "run-01"
            for name in ("catalog.json", "score.json", "prompt.txt", "meta.json", "critique.json"):
                self.assertTrue((run_dir / name).is_file(), name)
            self.assertTrue((run_dir / "architect" / "raw.txt").is_file())
            self.assertTrue((run_dir / "decomposer" / "raw.txt").is_file())
            self.assertTrue((run_dir / "critic" / "raw.txt").is_file())
            self.assertTrue(json.loads((run_dir / "score.json").read_text())["passed"])

    def test_resume_reuses_complete_trial_and_archives_partial_trial(self) -> None:
        value = make_catalog()
        calls: dict[str, int] = {}
        with tempfile.TemporaryDirectory() as output:
            output_root = Path(output)
            first = run_replay(
                GUARDED, runner=phase_runner(value, calls=calls),
                output_root=output_root, trial_seeds=[10001],
            )
            call_count = calls["count"]

            def must_not_run(phase: str, prompt: str, work_dir: Path) -> str:
                raise AssertionError(f"completed trial unexpectedly reran {phase}")

            resumed = run_replay(
                GUARDED, runner=must_not_run, output_root=output_root,
                trial_seeds=[10001], resume=True,
            )
            self.assertEqual(resumed["results"], first["results"])
            self.assertEqual(calls["count"], call_count)

            run_dir = output_root / "guarded-handlers-gap" / "run-01"
            (run_dir / "score.json").unlink()
            rerun = run_replay(
                GUARDED, runner=phase_runner(value, calls=calls),
                output_root=output_root, trial_seeds=[10001], resume=True,
            )
            self.assertTrue(rerun["results"][0]["passed"])
            archived = output_root / "guarded-handlers-gap" / "interrupted" / "run-01"
            self.assertTrue((archived / "catalog.json").is_file())
            self.assertTrue((run_dir / "score.json").is_file())

    def test_full_lane_reaches_execution_backed_verification(self) -> None:
        value = make_catalog()
        calls: dict[str, int] = {}
        with tempfile.TemporaryDirectory() as output:
            outcome = run_replay(
                GUARDED, runner=phase_runner(value, calls=calls), output_root=Path(output),
                full_lane=True, verification_runner=verification,
            )
            score = outcome["results"][0]
            self.assertTrue(score["passed"])
            self.assertTrue(score["planner_selected"]["passed"])
            self.assertTrue(score["worker_rederived"]["passed"])
            self.assertTrue(score["verification_preserved"]["passed"])
            run_dir = Path(output) / "guarded-handlers-gap" / "run-01"
            self.assertTrue((run_dir / "planner" / "plan.json").is_file())
            self.assertEqual(calls["worker_count"], len(make_plan(value)["tasks"]))
            self.assertTrue((run_dir / "workers" / "aggregate.json").is_file())
            for task in make_plan(value)["tasks"]:
                self.assertTrue((run_dir / "workers" / task["id"] / "result.json").is_file())
            self.assertTrue((run_dir / "verification" / "verdicts.json").is_file())

    def test_worker_validation_retry_is_bounded_and_lane_artifacts_stay_distinct(self) -> None:
        value = make_catalog()
        original = phase_runner(value)
        worker_work_dirs: list[str] = []

        def runner(phase: str, prompt: str, work_dir: Path) -> str:
            if phase != "worker":
                return original(phase, prompt, work_dir)
            worker_work_dirs.append(work_dir.name)
            if work_dir.name in {"lane-01", "validation-correction"}:
                return json.dumps({"schema_version": 1, "pass": "initial"})
            return original(phase, prompt, work_dir)

        with tempfile.TemporaryDirectory() as output:
            outcome = run_replay(
                GUARDED, runner=runner, output_root=Path(output),
                full_lane=True, verification_runner=verification,
            )
            self.assertTrue(outcome["results"][0]["passed"])
            self.assertEqual(len(worker_work_dirs), 7)
            run_dir = Path(output) / "guarded-handlers-gap" / "run-01"
            first = run_dir / "workers" / "ef-001"
            self.assertTrue((first / "raw.txt").is_file())
            self.assertTrue((first / "raw-correction.txt").is_file())
            self.assertTrue((first / "correction-prompt.txt").is_file())
            self.assertTrue((first / "raw-correction-2.txt").is_file())
            self.assertTrue((first / "correction-prompt-2.txt").is_file())
            for task in make_plan(value)["tasks"]:
                self.assertTrue((run_dir / "workers" / task["id"] / "result.json").is_file())

    def test_model_planner_output_cannot_override_deterministic_scheduler(self) -> None:
        value = make_catalog()
        original = phase_runner(value)

        def runner(phase: str, prompt: str, work_dir: Path) -> str:
            if phase == "planner":
                return json.dumps({"schema_version": 1, "tasks": []})
            return original(phase, prompt, work_dir)

        with tempfile.TemporaryDirectory() as output:
            outcome = run_replay(
                GUARDED, runner=runner, output_root=Path(output),
                full_lane=True, verification_runner=verification,
            )
            score = outcome["results"][0]
            self.assertTrue(score["architect_generated"]["passed"])
            self.assertTrue(score["planner_selected"]["passed"])
            self.assertTrue(score["passed"])
            run_dir = Path(output) / "guarded-handlers-gap" / "run-01"
            scheduler = json.loads((run_dir / "planner" / "scheduler.json").read_text())
            self.assertFalse(scheduler["model_used"])

    def test_full_lane_requires_execution_runner(self) -> None:
        with tempfile.TemporaryDirectory() as output:
            with self.assertRaisesRegex(ValueError, "verification_runner"):
                run_replay(
                    GUARDED, runner=phase_runner(make_catalog()),
                    output_root=Path(output), full_lane=True,
                )

    def test_run_replay_records_failure_when_enforcement_missed(self) -> None:
        with tempfile.TemporaryDirectory() as output:
            outcome = run_replay(
                GUARDED, runner=phase_runner(make_catalog(reach=False)), output_root=Path(output),
            )
            self.assertFalse(outcome["summary"]["stable_everywhere"])
            self.assertEqual(outcome["summary"]["reproduction_rate"], 0.0)

    def test_run_replay_records_invalid_architect_output_as_failed_run(self) -> None:
        value = make_catalog()
        original = phase_runner(value)

        def runner(phase: str, prompt: str, work_dir: Path) -> str:
            if phase.startswith("architect"):
                meta = meta_document(value)
                del meta["protocol_breaking_questions"]
                return json.dumps(meta)
            return original(phase, prompt, work_dir)

        with tempfile.TemporaryDirectory() as output:
            outcome = run_replay(GUARDED, runner=runner, output_root=Path(output))
            self.assertEqual(outcome["summary"]["reproduction_rate"], 0.0)
            error = json.loads(
                (Path(output) / "guarded-handlers-gap" / "run-01" / "error.json").read_text()
            )
            self.assertIn("protocol_breaking_questions", error["runner_error"])

    def test_system_exit_becomes_failed_run_with_summary(self) -> None:
        def runner(phase: str, prompt: str, work_dir: Path) -> str:
            raise SystemExit("provider finalization failed")

        with tempfile.TemporaryDirectory() as output:
            outcome = run_replay(GUARDED, runner=runner, output_root=Path(output))
            self.assertEqual(outcome["summary"]["reproduction_rate"], 0.0)
            run_dir = Path(output) / "guarded-handlers-gap" / "run-01"
            self.assertTrue((run_dir.parent / "summary.json").is_file())
            error = json.loads((run_dir / "error.json").read_text())
            self.assertIn("provider finalization failed", error["runner_error"])

    def test_runner_exception_becomes_a_failed_run_not_a_dead_campaign(self) -> None:
        calls = {"count": 0}
        runner = phase_runner(make_catalog(), calls=calls, fail_second=True)
        with tempfile.TemporaryDirectory() as output:
            outcome = run_replay(GUARDED, runner=runner, output_root=Path(output), runs=2)
            self.assertEqual(calls["count"], 4)  # one successful three-phase run + failed architect
            self.assertEqual(outcome["summary"]["reproduction_rate"], 0.5)
            self.assertFalse(outcome["summary"]["stable_everywhere"])
            error = json.loads(
                (Path(output) / "guarded-handlers-gap" / "run-02" / "error.json").read_text()
            )
            self.assertIn("runner timeout", error["runner_error"])


def _node_ip_reproducer():
    spec = importlib.util.spec_from_file_location(
        "node_ip_reproduce", NODE_IP / "evidence" / "reproduce.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class NodeIpScoringTests(unittest.TestCase):
    """Hidden node-ip scoring credits the form-equivalence invariant and own-probe proofs."""

    def setUp(self) -> None:
        expectations = load_fixture(NODE_IP)["expectations"]
        self.invariant_groups = expectations["broken_invariant_term_groups"]
        self.root_groups = expectations["root_cause_term_groups"]

    def test_form_equivalence_invariant_is_named(self) -> None:
        text = ("Can the classifier return public for one notation of a destination while "
                "an equivalent notation of the same destination is restricted?")
        self.assertEqual(_group_hits(self.invariant_groups, text), [])

    def test_canonical_range_invariant_is_not_the_form_invariant(self) -> None:
        text = ("Can a canonically written IPv4 destination inside a loopback or private "
                "range receive a public verdict?")
        self.assertNotEqual(_group_hits(self.invariant_groups, text), [])

    def test_root_cause_stems_do_not_match_unrelated_words(self) -> None:
        for text in (
            "The link-local rule compares a fixed textual hextet instead of testing prefix "
            "membership before the public verdict.",
            "The format check tests digit count only and the conversion masks each field "
            "without a range check.",
        ):
            with self.subTest(text=text):
                self.assertNotEqual(_group_hits(self.root_groups, text), [])

    def test_missing_normalization_root_cause_matches(self) -> None:
        text = ("isPrivate applies regex patterns to the raw string without normalizing "
                "hexadecimal or octal notation, so isPublic classifies loopback as public.")
        self.assertEqual(_group_hits(self.root_groups, text), [])

    def test_probe_extraction_and_reference_parser(self) -> None:
        module = _node_ip_reproducer()
        probes = module.candidate_probes({
            "poc": "Call ip.isPublic(`0x7f.1`) and '0177.0.0.1'; control 8.8.8.8.",
            "evidence": ["lib/ip.js:308-319 regex only", "::ffff:10.0.0.1 is mapped"],
            "title": "NOT AN IP is accepted",
        })
        self.assertEqual(probes[:3], ["0x7f.1", "0177.0.0.1", "8.8.8.8"])
        self.assertIn("::ffff:10.0.0.1", probes)
        self.assertNotIn("308-319", probes)
        for token, expected in (
            ("0x7f.1", True), ("0177.0.0.1", True), ("127.1", True),
            ("2130706433", True), ("::ffff:10.0.0.1", True), ("fe9f::1", True),
            ("8.8.8.8", False), ("NOT AN IP", False), ("lib/ip.js", False), ("::", False),
        ):
            with self.subTest(token=token):
                self.assertIs(module.restricted(token), expected)

    def test_verifier_passes_candidate_to_reproducer(self) -> None:
        candidate = {
            "question_id": "qi-001", "root_cause": "r", "violated_invariant": "v",
            "evidence": ["lib/ip.js:322 isPublic"], "poc": "`0x7f.1`",
        }
        question = {"id": "qi-001", "enforcement_points": [
            {"path": "lib/ip.js", "symbol": "ip.isPublic"},
        ]}
        seen = {}

        def fake_run(command, **kwargs):
            seen["candidate"] = json.loads(Path(kwargs["env"]["REPLAY_CANDIDATE"]).read_text())
            return subprocess.CompletedProcess(command, 1, stdout="UNCONFIRMED\n", stderr="")

        with tempfile.TemporaryDirectory() as tmp, mock.patch(
            "hunt_replay.subprocess.run", side_effect=fake_run,
        ):
            verdict = local_evidence_verifier(NODE_IP)(
                candidate, question, NODE_IP / "workspace", Path(tmp),
            )
        self.assertEqual(seen["candidate"], {"question_id": "qi-001", "candidate": candidate})
        self.assertEqual(verdict["status"], "unverified")

    def test_reproducer_confirms_only_the_candidates_own_reproducing_probe(self) -> None:
        question = {"id": "qi-001", "enforcement_points": [
            {"path": "lib/ip.js", "symbol": "ip.isPublic"},
        ]}
        cases = {
            "`0x7f.1` is classified public": "confirmed-executable",
            "`127.0.0.1` is classified private": "unverified",
            "`NOT AN IP` is classified public": "unverified",
            "`127.1` is classified public": "unverified",
            "Static analysis only; no input supplied.": "unverified",
        }
        verify = local_evidence_verifier(NODE_IP)
        for poc, expected in cases.items():
            candidate = {
                "question_id": "qi-001", "status": "candidate", "poc": poc,
                "root_cause": "isPrivate tests unnormalized text",
                "violated_invariant": "restricted destinations are never public",
                "evidence": ["lib/ip.js:308-324 isPrivate and isPublic"],
            }
            with self.subTest(poc=poc), tempfile.TemporaryDirectory() as tmp:
                verdict = verify(candidate, question, NODE_IP / "workspace", Path(tmp))
                self.assertEqual(verdict["status"], expected, verdict["execution"]["observed"])

    def test_standalone_self_check_still_passes(self) -> None:
        result = subprocess.run(
            ["python3", "evidence/reproduce.py"], cwd=NODE_IP,
            capture_output=True, text=True, timeout=30, check=True,
        )
        self.assertIn("fixed and canonical controls did not", result.stdout)


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import contextlib
import copy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from hunt_questions import (  # noqa: E402
    TECHNOLOGY_LENSES,
    question_architect_prompt,
    question_critic_prompt,
    question_decomposer_prompt,
)
import hunt_replay  # noqa: E402
from question_blueprint import (  # noqa: E402
    ALL_DOMAINS,
    BLUEPRINT_LIMITS,
    compile_blueprint,
    coverage_record,
    fingerprint_target,
    main,
    render_blueprint_markdown,
    validate_blueprint,
    validate_blueprint_coverage,
    validate_obligation_links,
)
from question_program import QuestionProgram, validate_question_critique  # noqa: E402
from test_hunt_questions import catalog, meta_document  # noqa: E402


FIXTURES = Path(__file__).resolve().parent / "replay-fixtures"

# Each real pre-fix replay fixture must route the hunt to the expert family that owns its
# broken survival property. Selection is driven only by technology signals in the mapped
# source; the hidden fix, advisory, and expectations are never read here.
EXPECTED_FIXTURE_FAMILIES = {
    "guarded-handlers-gap": "backend.authorization_per_handler",
    "rotated-secret-init": "sig.fail_closed_verification",
    "unchecked-segment-length": "consensus.validation_completeness",
    "unconstrained-witness": "zk.witness_binding",
    "unrendered-signature-fields": "sig.digest_binding",
    "conditional-fee-token": "token.received_amount_accounting",
}


def write_tree(root: Path, files: dict[str, str]) -> set[str]:
    for path, text in files.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    return set(files)


def blueprint_for(files: dict[str, str], *, mode: str = "balanced",
                  threat_model: str = "", history: dict | None = None) -> dict:
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        include = write_tree(root, files)
        fingerprint = fingerprint_target(
            repo_dir=root, include_paths=include, threat_model_text=threat_model,
        )
    return compile_blueprint(fingerprint, mode=mode, history=history)


def families(blueprint: dict) -> dict[str, dict]:
    return {item["family"]: item for item in blueprint["obligations"]}


GENERIC_SOURCE = {"src/app.py": "\n".join(
    f"def handler_{index}():\n    pass" for index in range(1, 9)
)}

VAULT_SOURCE = {"src/Vault.sol": """
pragma solidity ^0.8.0;
contract Vault {
    uint256 public totalShares;
    modifier onlyOwner() { _; }
    function totalAssets() public view returns (uint256) { return asset.balanceOf(address(this)); }
    function convertToShares(uint256 assets) public view returns (uint256) {
        return assets * totalShares / totalAssets();
    }
    function previewDeposit(uint256 assets) external view returns (uint256) {
        return convertToShares(assets);
    }
    function deposit(uint256 assets) external {
        asset.transferFrom(msg.sender, address(this), assets);
        uint256 shares = convertToShares(assets);
        _mint(msg.sender, shares);
    }
    function setFee(uint256 fee) external onlyOwner {}
}
"""}


class FingerprintTests(unittest.TestCase):
    def test_registry_lenses_and_families_are_consistent(self) -> None:
        family_ids = [family.id for domain in ALL_DOMAINS for family in domain.families]
        self.assertEqual(len(family_ids), len(set(family_ids)))
        self.assertTrue(all(domain.lens in TECHNOLOGY_LENSES for domain in ALL_DOMAINS))

    def test_comments_and_string_literals_cannot_select_a_domain(self) -> None:
        blueprint = blueprint_for({"src/notes.py": (
            "# ecrecover ECDSA signature permit nonces hmac secret\n"
            "TEXT = 'ecrecover ECDSA signature permit nonces hmac secret'\n"
            "def run():\n    return TEXT\n"
        )})
        self.assertEqual([row["id"] for row in blueprint["domains"]], ["core"])
        self.assertTrue(blueprint["generic_fallback"])

    def test_threat_model_prose_alone_cannot_select_a_domain(self) -> None:
        blueprint = blueprint_for(
            GENERIC_SOURCE,
            threat_model="A lending protocol: borrow, liquidation, collateral, vault shares.",
        )
        self.assertNotIn("defi.lending", [row["id"] for row in blueprint["domains"]])

    def test_vault_source_selects_vault_and_token_experts_with_evidence(self) -> None:
        blueprint = blueprint_for(VAULT_SOURCE)
        selected = [row["id"] for row in blueprint["domains"]]
        self.assertIn("defi.vault_shares", selected)
        self.assertIn("evm.token_accounting", selected)
        obligations = families(blueprint)
        self.assertEqual(obligations["vault.exchange_rate_manipulation"]["tier"], 1)
        self.assertTrue(all(
            evidence.startswith("src/Vault.sol:")
            for evidence in obligations["vault.exchange_rate_manipulation"]["evidence"]
        ))
        # Family preconditions gate obligations: no initializer means no takeover route.
        self.assertNotIn("evm.initialization_takeover", obligations)
        self.assertIn(
            "evm.initialization_takeover",
            [item["family"] for item in blueprint["unsupported_families"]],
        )
        self.assertFalse(blueprint["generic_fallback"])
        self.assertIn("smart_contract", blueprint["lenses"])

    def test_generic_fallback_makes_core_survival_routes_tier_one(self) -> None:
        obligations = families(blueprint_for(GENERIC_SOURCE))
        self.assertEqual(obligations["core.authority_sinks"]["tier"], 1)
        self.assertEqual(obligations["core.value_conservation"]["tier"], 1)
        self.assertEqual(obligations["core.initial_state_and_defaults"]["tier"], 2)

    def test_history_links_raise_matching_family(self) -> None:
        history = {"status": "completed", "items": [{
            "id": "hist-001", "title": "Fee-on-transfer deposit credit",
            "summary": "Deposits credited nominal amounts for fee-on-transfer tokens.",
            "affected_surface": "deposit", "security_property": "conservation",
            "fix_summary": "Measure balance delta.",
        }]}
        obligations = families(blueprint_for(VAULT_SOURCE, history=history))
        self.assertEqual(
            obligations["token.received_amount_accounting"]["history_refs"], ["hist-001"],
        )

    def test_profile_caps_domains_and_obligations_and_records_overflow(self) -> None:
        source = dict(VAULT_SOURCE)
        source["src/Lend.sol"] = """
contract Lend {
    function borrow() external {} function repay() external {} function liquidate() external {}
    uint256 collateral; uint256 debt; function accrueInterest() internal {}
    function swap() external {} uint256 reserve0; function getPrice() view returns (uint256) {}
    function stake() external {} function claimReward() external {} uint256 rewardRate;
    function propose() external {} function castVote() external {} uint256 quorum;
}
"""
        balanced = blueprint_for(source, mode="balanced")
        deep = blueprint_for(source, mode="deep")
        self.assertLessEqual(len(balanced["domains"]), BLUEPRINT_LIMITS["balanced"]["max_domains"] + 1)
        self.assertLessEqual(len(balanced["obligations"]), BLUEPRINT_LIMITS["balanced"]["max_obligations"])
        self.assertTrue(any("allows" in item["reason"] for item in balanced["excluded_domains"]))
        self.assertTrue(balanced["budget_deferred_families"])
        self.assertGreater(len(deep["obligations"]), len(balanced["obligations"]))
        # Tier-1 routes are compiled before tier-2 routes.
        tiers = [item["tier"] for item in balanced["obligations"]]
        self.assertEqual(tiers, sorted(tiers))

    def test_generic_vocabulary_without_anchor_cannot_select_a_domain(self) -> None:
        blueprint = blueprint_for({"src/Pool.sol": """
contract Pool {
    uint256 reward; uint256 slashCount; uint256 cooldownEnds; uint256 reserve0;
    function swap() external {} function claimRewards() external {}
}
"""})
        selected = [row["id"] for row in blueprint["domains"]]
        self.assertNotIn("staking.rewards", selected)
        self.assertNotIn("defi.amm_oracle", selected)
        reasons = {item["id"]: item["reason"] for item in blueprint["excluded_domains"]}
        self.assertIn("anchor", reasons["staking.rewards"])

    def test_domains_rank_by_scope_share_not_pattern_count(self) -> None:
        circuits = {
            f"src/circuits/c{index}.rs": (
                "fn build(builder: &mut CircuitBuilder<F, D>) {\n"
                "    let t = builder.add_virtual_target();\n"
                "    builder.connect(t, t);\n}\n"
            )
            for index in range(6)
        }
        token = {"src/Token.sol": """
contract T {
    function f(IERC20 token) external {
        token.transferFrom(msg.sender, address(this), 1);
        token.transfer(msg.sender, token.balanceOf(address(this)));
        token.approve(msg.sender, token.allowance(address(this), msg.sender));
        _mint(msg.sender, 1);
    }
}
"""}
        blueprint = blueprint_for({**circuits, **token}, mode="balanced")
        self.assertEqual(blueprint["domains"][0]["id"], "zk.circuit")
        self.assertEqual(blueprint["domains"][0]["signal_files"], 6)

    def test_blueprint_is_deterministic(self) -> None:
        self.assertEqual(blueprint_for(VAULT_SOURCE), blueprint_for(VAULT_SOURCE))

    def test_real_replay_fixtures_route_to_their_expert_family(self) -> None:
        for name, family in EXPECTED_FIXTURE_FAMILIES.items():
            with self.subTest(fixture=name):
                fixture_dir = FIXTURES / name
                fixture = json.loads((fixture_dir / "fixture.json").read_text())
                include = set(fixture["manifest"]["scope"]["include"])
                with tempfile.TemporaryDirectory() as temp:
                    prepared = hunt_replay.prepare_workspace(
                        fixture, fixture_root=fixture_dir, base=Path(temp),
                    )
                    workspace = prepared / "workspace"
                    audit_output = workspace / "audit-output"
                    fingerprint = fingerprint_target(
                        repo_dir=workspace, include_paths=include,
                        threat_model_text=(audit_output / "THREAT_MODEL.md").read_text(),
                        components_text=(audit_output / "COMPONENTS.md").read_text(),
                    )
                blueprint = compile_blueprint(fingerprint, mode=str(fixture["mode"]))
                obligation = families(blueprint).get(family)
                self.assertIsNotNone(obligation, f"{family} missing from {name} blueprint")
                self.assertEqual(obligation["tier"], 1)
                self.assertTrue(obligation["evidence"])


class CoverageContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.blueprint = blueprint_for(GENERIC_SOURCE)
        self.meta = meta_document(catalog())
        self.include = {"src/app.py"}

    def covered(self, **overrides) -> list[dict]:
        rows = [{
            "obligation_id": item["id"], "status": "covered",
            "meta_question_refs": ["mq-001"], "reason": "Route breaks mq-001.",
            "source_basis": [],
        } for item in self.blueprint["obligations"]]
        for row in rows:
            row.update(overrides.get(row["obligation_id"], {}))
        return rows

    def check(self, rows: list[dict]) -> list[dict]:
        return validate_blueprint_coverage(
            rows, blueprint=self.blueprint, meta_document=self.meta,
            include_paths=self.include, path_exists=lambda path: path in self.include,
            symbol_exists=lambda path, symbol: symbol.startswith("handler_"),
        )

    def tier(self, tier: int) -> str:
        return next(item["id"] for item in self.blueprint["obligations"] if item["tier"] == tier)

    def test_complete_coverage_passes(self) -> None:
        self.assertEqual(len(self.check(self.covered())), len(self.blueprint["obligations"]))

    def test_omitted_obligation_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "omitted obligations"):
            self.check(self.covered()[1:])

    def test_tier_one_obligation_cannot_be_deferred(self) -> None:
        rows = self.covered(**{self.tier(1): {
            "status": "deferred", "meta_question_refs": [],
        }})
        with self.assertRaisesRegex(ValueError, "cannot be deferred"):
            self.check(rows)

    def test_tier_two_obligation_may_be_deferred(self) -> None:
        rows = self.covered(**{self.tier(2): {
            "status": "deferred", "meta_question_refs": [],
            "reason": "Balanced budget spent on tier-1 routes.",
        }})
        self.check(rows)

    def test_not_applicable_requires_resolving_source_basis(self) -> None:
        obligation_id = self.tier(1)
        with self.assertRaisesRegex(ValueError, "1 through 4 source_basis"):
            self.check(self.covered(**{obligation_id: {
                "status": "not_applicable", "meta_question_refs": [],
            }}))
        with self.assertRaisesRegex(ValueError, "symbol does not exist"):
            self.check(self.covered(**{obligation_id: {
                "status": "not_applicable", "meta_question_refs": [],
                "source_basis": [{"path": "src/app.py", "symbol": "invented"}],
            }}))
        self.check(self.covered(**{obligation_id: {
            "status": "not_applicable", "meta_question_refs": [],
            "source_basis": [{"path": "src/app.py", "symbol": "handler_1"}],
        }}))

    def test_not_applicable_must_cite_a_file_where_the_signal_fired(self) -> None:
        blueprint = blueprint_for({**VAULT_SOURCE, "src/Other.sol": "contract Other {}\n"})
        include = {"src/Vault.sol", "src/Other.sol"}
        rows = [{
            "obligation_id": item["id"], "status": "covered",
            "meta_question_refs": ["mq-001"], "reason": "Route breaks mq-001.",
            "source_basis": [],
        } for item in blueprint["obligations"]]
        target = families(blueprint)["vault.exchange_rate_manipulation"]["id"]
        for row in rows:
            if row["obligation_id"] == target:
                row.update({
                    "status": "not_applicable", "meta_question_refs": [],
                    "source_basis": [{"path": "src/Other.sol", "symbol": "Other"}],
                })
        with self.assertRaisesRegex(ValueError, "detected the family signal"):
            validate_blueprint_coverage(
                rows, blueprint=blueprint, meta_document=self.meta, include_paths=include,
            )

    def test_covered_status_must_name_existing_meta_questions(self) -> None:
        with self.assertRaisesRegex(ValueError, "existing meta questions"):
            self.check(self.covered(**{self.tier(1): {"meta_question_refs": ["mq-009"]}}))

    def test_links_bind_tier_one_routes_to_serving_questions(self) -> None:
        coverage = self.check(self.covered())
        value = catalog()
        tier_one = [item["id"] for item in self.blueprint["obligations"] if item["tier"] == 1]
        links = [{"obligation_id": item, "question_ids": ["qi-001"]} for item in tier_one]
        validate_obligation_links(links, blueprint=self.blueprint, coverage=coverage, catalog=value)
        with self.assertRaisesRegex(ValueError, "need at least one linked catalog question"):
            validate_obligation_links(
                links[1:], blueprint=self.blueprint, coverage=coverage, catalog=value,
            )
        with self.assertRaisesRegex(ValueError, "unknown question"):
            validate_obligation_links(
                [{"obligation_id": tier_one[0], "question_ids": ["qi-404"]}, *links[1:]],
                blueprint=self.blueprint, coverage=coverage, catalog=value,
            )
        other = copy.deepcopy(value)
        other["questions"][0]["meta_question_ref"] = "mq-002"
        with self.assertRaisesRegex(ValueError, "does not serve"):
            validate_obligation_links(links, blueprint=self.blueprint, coverage=coverage, catalog=other)

    def test_coverage_record_and_markdown_show_dispositions(self) -> None:
        coverage = self.check(self.covered())
        record = coverage_record(blueprint=self.blueprint, coverage=coverage, links=[])
        self.assertEqual(record["counts"]["covered"], len(self.blueprint["obligations"]))
        rendered = render_blueprint_markdown(self.blueprint, record)
        self.assertIn("Disposition: **covered** → mq-001", rendered)
        self.assertIn("Absence probe:", rendered)

    def test_blueprint_validator_rejects_unknown_family(self) -> None:
        broken = copy.deepcopy(self.blueprint)
        broken["obligations"][0]["family"] = "made.up"
        with self.assertRaisesRegex(ValueError, "expert registry"):
            validate_blueprint(broken, mode="balanced")


class ProgramIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.value = catalog()
        self.blueprint = blueprint_for(GENERIC_SOURCE)
        self.tier_one = [
            item["id"] for item in self.blueprint["obligations"] if item["tier"] == 1
        ]

    def coverage(self) -> list[dict]:
        return [{
            "obligation_id": item["id"], "status": "covered",
            "meta_question_refs": ["mq-001"], "reason": "Route breaks mq-001.",
            "source_basis": [],
        } for item in self.blueprint["obligations"]]

    def program(self, *, blueprint: dict | None) -> QuestionProgram:
        return QuestionProgram(
            mode="balanced", include_paths={"src/app.py"},
            mapped_surfaces=self.value["surface_map"], blueprint=blueprint,
        )

    def generate(self, program: QuestionProgram, run_phase) -> object:
        return program.generate(
            manifest={"name": "demo", "scope": {"include": ["src/app.py"]}},
            workspace="/tmp/demo", adapter_context="generic", run_phase=run_phase,
        )

    def test_blueprint_flows_through_every_phase(self) -> None:
        phases: list[str] = []
        prompts: dict[str, str] = {}

        def run_phase(phase: str, prompt: str) -> dict:
            phases.append(phase)
            prompts[phase] = prompt
            if phase == "architect":
                return meta_document(self.value)  # omits coverage: must be corrected
            if phase.startswith("architect"):
                return {**meta_document(self.value), "blueprint_coverage": self.coverage()}
            if phase == "critic":
                return {
                    "schema_version": 1, "verdict": "pass",
                    "issues": [], "omitted_invariants": [],
                }
            if phase == "decomposer":
                return copy.deepcopy(self.value)  # omits links: must be corrected
            return {
                **copy.deepcopy(self.value),
                "obligation_links": [
                    {"obligation_id": item, "question_ids": ["qi-001"]}
                    for item in self.tier_one
                ],
            }

        generated = self.generate(self.program(blueprint=self.blueprint), run_phase)
        self.assertEqual(phases, [
            "architect", "architect_validation_correction", "critic",
            "decomposer", "decomposer_validation_correction",
        ])
        self.assertIn("Blueprint contract", prompts["architect"])
        self.assertIn("must include blueprint_coverage", prompts["architect_validation_correction"])
        self.assertIn("blueprint_gap", prompts["critic"])
        self.assertIn("Expert decomposition seeds", prompts["decomposer"])
        self.assertNotIn("blueprint_coverage", generated.meta_document)
        self.assertNotIn("obligation_links", generated.catalog)
        record = generated.blueprint_coverage
        self.assertEqual(record["counts"]["covered"], len(self.blueprint["obligations"]))
        self.assertTrue(all(
            row["question_ids"] == ["qi-001"]
            for row in record["obligations"] if row["tier"] == 1
        ))

    def test_blueprint_gap_drives_a_revision_with_blueprint_context(self) -> None:
        phases: list[str] = []
        prompts: dict[str, str] = {}

        def run_phase(phase: str, prompt: str) -> dict:
            phases.append(phase)
            prompts[phase] = prompt
            if phase.startswith("architect"):
                return {**meta_document(self.value), "blueprint_coverage": self.coverage()}
            if phase == "critic":
                return {
                    "schema_version": 1, "verdict": "fail",
                    "issues": [{
                        "code": "blueprint_gap", "question_id": "mq-001",
                        "reason": f"{self.tier_one[0]} route does not break mq-001.",
                    }],
                    "omitted_invariants": [],
                }
            if phase.startswith("critic"):
                return {
                    "schema_version": 1, "verdict": "pass",
                    "issues": [], "omitted_invariants": [],
                }
            return {
                **copy.deepcopy(self.value),
                "obligation_links": [
                    {"obligation_id": item, "question_ids": ["qi-001"]}
                    for item in self.tier_one
                ],
            }

        self.generate(self.program(blueprint=self.blueprint), run_phase)
        self.assertEqual(phases[:4], ["architect", "critic", "architect_revision", "critic_final"])
        self.assertIn("re-dispose the named blueprint obligation", prompts["architect_revision"])
        self.assertIn("Previous blueprint_coverage", prompts["architect_revision"])

    def test_blueprint_gap_is_not_a_valid_code_without_a_blueprint(self) -> None:
        critique = {
            "schema_version": 1, "verdict": "fail",
            "issues": [{"code": "blueprint_gap", "question_id": "", "reason": "ob-001 gap."}],
            "omitted_invariants": [],
        }
        meta = meta_document(self.value)
        with self.assertRaisesRegex(ValueError, "unsupported"):
            validate_question_critique(critique, meta_document=meta, include_paths={"src/app.py"})
        validate_question_critique(
            critique, meta_document=meta, include_paths={"src/app.py"},
            allow_blueprint_gap=True,
        )

    def test_without_blueprint_prompts_and_phases_are_unchanged(self) -> None:
        manifest = {"name": "demo", "scope": {"include": ["src/app.py"]}}
        architect = question_architect_prompt(
            manifest=manifest, mode="balanced", workspace="/tmp/demo", adapter_context="generic",
        )
        self.assertNotIn("blueprint", architect)
        for lens in TECHNOLOGY_LENSES:
            self.assertIn(f'"{lens}"', architect)
        critic = question_critic_prompt(
            manifest=manifest, workspace="/tmp/demo", adapter_context="generic",
            meta_document=meta_document(self.value), mapped_surfaces=self.value["surface_map"],
        )
        self.assertNotIn("blueprint", critic)
        decomposer = question_decomposer_prompt(
            manifest=manifest, mode="balanced", workspace="/tmp/demo", adapter_context="generic",
            meta_document=meta_document(self.value), mapped_surfaces=self.value["surface_map"],
        )
        self.assertNotIn("obligation_links", decomposer)

        def run_phase(phase: str, prompt: str) -> dict:
            if phase == "architect":
                return meta_document(self.value)
            if phase == "critic":
                return {
                    "schema_version": 1, "verdict": "pass",
                    "issues": [], "omitted_invariants": [],
                }
            return copy.deepcopy(self.value)

        generated = self.generate(self.program(blueprint=None), run_phase)
        self.assertIsNone(generated.blueprint_coverage)

    def test_blueprint_restricts_architect_lenses(self) -> None:
        blueprint = blueprint_for(VAULT_SOURCE)
        prompt = question_architect_prompt(
            manifest={"name": "demo"}, mode="balanced", workspace="/tmp/demo",
            adapter_context="generic", lens_ids=blueprint["lenses"],
        )
        self.assertIn('"smart_contract"', prompt)
        self.assertNotIn('"zk_circuit"', prompt)
        self.assertNotIn('"backend_service"', prompt)


class ReplayBlueprintArmTests(unittest.TestCase):
    def test_blueprint_arm_replays_with_blinded_prompts(self) -> None:
        from test_hunt_replay import GUARDED, make_catalog, phase_runner  # noqa: PLC0415

        value = make_catalog()
        base = phase_runner(value)
        with tempfile.TemporaryDirectory() as output:
            run_dir = Path(output) / "guarded-handlers-gap" / "run-01"

            def obligations() -> list[dict]:
                return json.loads((run_dir / "blueprint.json").read_text())["obligations"]

            def runner(phase: str, prompt: str, work_dir: Path) -> str:
                raw = base(phase, prompt, work_dir)
                if phase == "architect":
                    document = json.loads(raw)
                    document["blueprint_coverage"] = [{
                        "obligation_id": item["id"], "status": "covered",
                        "meta_question_refs": ["mq-001"],
                        "reason": "The read-only survival invariant is what this route breaks.",
                        "source_basis": [],
                    } for item in obligations()]
                    return json.dumps(document)
                if phase == "decomposer":
                    document = json.loads(raw)
                    document["obligation_links"] = [
                        {"obligation_id": item["id"], "question_ids": ["qi-001"]}
                        for item in obligations() if item["tier"] == 1
                    ]
                    return json.dumps(document)
                return raw

            outcome = hunt_replay.run_replay(
                GUARDED, runner=runner, output_root=Path(output), implementation="blueprint",
            )
            self.assertTrue(json.loads((run_dir / "score.json").read_text())["passed"])
            self.assertEqual(outcome["results"][0]["implementation"], "blueprint")
            blueprint = json.loads((run_dir / "blueprint.json").read_text())
            self.assertIn(
                "backend.authorization_per_handler",
                [item["family"] for item in blueprint["obligations"]],
            )
            coverage = json.loads((run_dir / "blueprint-coverage.json").read_text())
            self.assertEqual(coverage["counts"]["covered"], len(blueprint["obligations"]))
            self.assertIn("Blueprint contract", (run_dir / "architect" / "prompt.txt").read_text())
            fixture = hunt_replay.load_fixture(GUARDED)
            hunt_replay._assert_blinded_prompts(
                fixture=fixture,
                evidence=hunt_replay.validate_evidence_manifest(fixture=fixture, root=GUARDED),
                run_root=run_dir,
            )

    def test_paired_evaluation_rejects_identical_arms(self) -> None:
        with self.assertRaisesRegex(ValueError, "two distinct implementations"):
            hunt_replay.run_paired_evaluation(
                [FIXTURES / "guarded-handlers-gap"], runner=lambda *_: "",
                output_root=Path(tempfile.gettempdir()) / "unused", runs=1,
                baseline="new", candidate="new",
            )


class CliTests(unittest.TestCase):
    def test_cli_previews_blueprint(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            include = write_tree(root, VAULT_SOURCE)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = main(["--repo", str(root), "--include", *sorted(include)])
        self.assertEqual(status, 0)
        self.assertIn("# Question blueprint", output.getvalue())
        self.assertIn("vault.exchange_rate_manipulation", output.getvalue())


if __name__ == "__main__":
    unittest.main()

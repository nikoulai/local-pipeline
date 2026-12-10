#!/usr/bin/env python3
"""Re-score a preserved paired replay trial offline with the harness scoring functions.

No model is called. Scoring uses the saved catalog, plan, worker aggregate, and lane
error. Verification uses the saved verdicts unless ``--reverify`` re-runs the fixture
verifier on each active candidate.

Usage:
  python3 review-output/node-ip-scoring-fix/rescore.py RECEIPTS_DIR FIXTURE_ROOT \
      [--reverify] [--json OUT]
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "bin"))

from hunt_replay import (  # noqa: E402
    _group_hits,
    load_fixture,
    local_evidence_verifier,
    score_catalog,
    score_complete_lane,
    score_legacy_catalog,
    summarize_paired,
    validate_replay_verification,
)

FIDELITY_FIELDS = (
    ("meta_invariant_named", "naming_meta_ids"),
    ("verified_question_ids",),
    ("verified_root_cause_count",),
    ("worker_rederived", "passed"),
    ("verification_preserved", "passed"),
    ("invariant_to_verified_root_cause", "passed"),
)
ACTIVE = {"lead", "candidate", "needs_live"}


def _load(path: Path):
    return json.loads(path.read_text())


def _field(score: dict, path: tuple[str, ...]):
    value = score
    for key in path:
        value = value.get(key) if isinstance(value, dict) else None
    return value


def _reverify(fixture_root: Path, catalog: dict, worker: dict) -> list[dict]:
    verify = local_evidence_verifier(fixture_root)
    questions = {str(item["id"]): item for item in catalog["questions"]}
    receipts = {str(item.get("question_id")): item for item in worker.get("question_receipts", [])}
    verdicts = []
    with tempfile.TemporaryDirectory() as tmp:
        for index, candidate in enumerate(worker.get("candidates", []), start=1):
            question_id = str(candidate.get("question_id", ""))
            if (
                candidate.get("status") not in ACTIVE
                or receipts.get(question_id, {}).get("outcome") != "surviving"
                or question_id not in questions
            ):
                continue
            work_dir = Path(tmp) / f"{question_id}-{index:02d}"
            work_dir.mkdir()
            verdicts.append(validate_replay_verification(verify(
                candidate, questions[question_id], fixture_root / "workspace", work_dir,
            )))
    return verdicts


def rescore_arm(run_dir: Path, fixture_root: Path, *, reverify: bool) -> dict:
    fixture = load_fixture(fixture_root)
    saved = _load(run_dir / "score.json")
    catalog = _load(run_dir / "catalog.json")
    if saved.get("implementation") == "old":
        base = score_legacy_catalog(_load(run_dir / "legacy-catalog.json"), catalog, fixture)
    else:
        base = score_catalog(catalog, fixture)
    plan = _load(run_dir / "planner" / "plan.json")
    worker = _load(run_dir / "workers" / "aggregate.json")
    verifications = (
        _reverify(fixture_root, catalog, worker) if reverify
        else _load(run_dir / "verification" / "verdicts.json")
    )
    score = score_complete_lane(
        catalog, fixture, plan=plan, worker=worker, verification=verifications,
        lane_error=str(saved.get("lane_error", "")), base_score=base,
    )
    root_groups = [[str(t).lower() for t in g] for g in fixture["expectations"]["root_cause_term_groups"]]
    invariant_groups = [
        [str(t).lower() for t in g] for g in fixture["expectations"]["broken_invariant_term_groups"]
    ]
    candidates = [
        {
            "question_id": item.get("question_id"),
            "title": item.get("title"),
            "root_cause_missing_groups": _group_hits(root_groups, str(item.get("root_cause", ""))),
            "invariant_missing_groups": _group_hits(
                invariant_groups, str(item.get("violated_invariant", "")),
            ),
        }
        for item in worker.get("candidates", [])
    ]
    full = json.loads(json.dumps(score))
    for key in ("fixture", "implementation", "trial_seed", "elapsed_seconds", "cost"):
        full[key] = saved.get(key)
    full.setdefault("useful_question_count", 0)
    full.setdefault("verified_root_cause_count", 0)
    full.setdefault("verified_question_ids", [])
    return {
        "_full_score": full,
        "implementation": saved.get("implementation"),
        "fidelity": {
            ".".join(path): {"saved": _field(saved, path), "rescored": _field(score, path)}
            for path in FIDELITY_FIELDS
        },
        "verifications": [
            {"question_id": v["question_id"], "status": v["status"],
             "observed": v["execution"]["observed"][:300]}
            for v in verifications
        ],
        "candidates": candidates,
        "score": {
            "naming_meta_ids": _field(score, ("meta_invariant_named", "naming_meta_ids")),
            "missing_groups_by_meta": _field(score, ("meta_invariant_named", "missing_groups_by_meta")),
            "verified_question_ids": score.get("verified_question_ids"),
            "verified_root_cause_count": score.get("verified_root_cause_count"),
            "useful_question_count": score.get("useful_question_count"),
            "worker_rederived": score.get("worker_rederived", {}).get("passed"),
            "verification_preserved": score.get("verification_preserved", {}).get("passed"),
            "invariant_to_verified_root_cause": score.get(
                "invariant_to_verified_root_cause", {},
            ).get("passed"),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("receipts", type=Path)
    parser.add_argument("fixture_root", type=Path)
    parser.add_argument("--reverify", action="store_true")
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    name = args.fixture_root.resolve().name
    report = {
        arm: rescore_arm(args.receipts / arm / name / "run-01", args.fixture_root.resolve(),
                         reverify=args.reverify)
        for arm in ("old", "new")
    }
    paired = summarize_paired(
        [report["old"].pop("_full_score")], [report["new"].pop("_full_score")],
        {name: load_fixture(args.fixture_root.resolve())},
    )
    report["paired"] = {
        key: paired[key] for key in (
            "passed", "regressions", "strict_improvements", "chain_strict_improvements",
        )
    }
    report["paired"]["arm_metrics"] = {arm: paired["arms"][arm]["metrics"] for arm in ("old", "new")}
    report["paired"]["verified_root_causes"] = {
        arm: paired["arms"][arm]["verified_root_causes"] for arm in ("old", "new")
    }
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.json:
        args.json.write_text(text)
    print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

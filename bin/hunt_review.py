"""Read local audit artifacts for human review."""

from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any, Iterator


MAX_BYTES = 4 * 1024 * 1024
GIT_ID = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})")
CLOSEOUT = Path("repo/audit-output/CLOSEOUT.md")
COVERAGE = Path("repo/audit-output/COVERAGE.jsonl")
COVERAGE_STATES = {"planned", "tested_no_issue", "rejected", "blocked", "partial", "candidate"}
LEGACY_PREFLIGHT_CHECKS = (
    "documented_as_intended",
    "matches_known_fix",
    "configuration_supported",
)
PREFLIGHT_CHECKS = (*LEGACY_PREFLIGHT_CHECKS, "matches_prior_report", "weakest_caller_reachable")
PREFLIGHT_BLOCKING_STATUSES = {
    "documented_as_intended": "confirmed",
    "matches_known_fix": "confirmed",
    "configuration_supported": "ruled_out",
    "matches_prior_report": "confirmed",
    "weakest_caller_reachable": "ruled_out",
}


def _read(path: Path) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"{path} must be a regular file")
        if info.st_size > MAX_BYTES:
            raise ValueError(f"{path} exceeds {MAX_BYTES} bytes")
        data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"{path} exceeds {MAX_BYTES} bytes")
    return data


def _artifact(root: Path, relative: Path) -> Path:
    if relative.is_absolute() or not relative.parts or ".." in relative.parts:
        raise ValueError(f"invalid artifact path: {relative}")
    path = root / relative
    for parent in path.parents:
        if parent == root:
            break
        if parent.is_symlink():
            raise ValueError(f"symlink in artifact path: {parent}")
    return path


def _json_object(data: bytes | str, label: str | Path) -> dict[str, Any]:
    result = json.loads(data)
    if not isinstance(result, dict):
        raise ValueError(f"{label} must contain a JSON object")
    return result


def _read_json(path: Path) -> dict[str, Any]:
    return _json_object(_read(path), path)


def _snapshot(run: Path) -> dict[str, Any]:
    manifest_path = run / "manifest.json"
    manifest_bytes = _read(manifest_path)
    manifest = _json_object(manifest_bytes, manifest_path)
    repository = manifest.get("repository")
    if not isinstance(repository, dict):
        raise ValueError("manifest is missing repository metadata")
    snapshot = _read_json(_artifact(run, Path("artifacts/snapshot.json")))
    manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
    if snapshot.get("manifest_sha256", manifest_hash) != manifest_hash:
        raise ValueError("manifest digest differs from the snapshot")
    commit = snapshot.get("commit")
    if not isinstance(commit, str) or not GIT_ID.fullmatch(commit):
        raise ValueError("snapshot is missing a pinned commit")
    if str(repository.get("commit", "")).lower() != commit:
        raise ValueError("manifest and snapshot name different commits")
    return {
        "run": run.name,
        "repository": repository.get("url"),
        "commit": commit,
        "tree": snapshot.get("tree"),
        "adapter": snapshot.get("adapter"),
        "manifest_sha256": manifest_hash,
    }


def _nonempty(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _references(value: Any) -> bool:
    return isinstance(value, list) and all(_nonempty(item) for item in value)


def _coverage_rows(path: Path) -> dict[str, dict[str, Any]]:
    latest: dict[str, dict[str, Any]] = {}
    cell_fields = ("component", "surface", "invariant")
    for line, text in enumerate(_read(path).decode("utf-8").splitlines(), 1):
        if not text.strip():
            continue
        label = f"{path.name}:{line}"
        try:
            row = _json_object(text, label)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{label}: {exc.msg}") from exc
        if any(not _nonempty(row.get(key)) for key in ("id", *cell_fields, "status")):
            raise ValueError(f"{label}: incomplete coverage event")
        event_id, status = row["id"], row["status"]
        if status not in COVERAGE_STATES:
            raise ValueError(f"{label}: unknown coverage status")
        if event_id not in latest and status != "planned":
            raise ValueError(f"{label}: first event for {event_id} must be planned")
        if event_id in latest and any(row[key] != latest[event_id][key] for key in cell_fields):
            raise ValueError(f"{label}: coverage cell {event_id} changed identity")
        if not _references(row.get("evidence")):
            raise ValueError(f"{label}: invalid evidence references")
        if status in {"tested_no_issue", "rejected"} and not row["evidence"]:
            raise ValueError(f"{label}: {status} requires an evidence reference")
        if status in {"blocked", "partial"} and not _nonempty(row.get("blocker")):
            raise ValueError(f"{label}: {status} requires a blocker")
        latest[event_id] = {
            "id": event_id,
            "component": row["component"],
            "surface": row["surface"],
            "invariant": row["invariant"],
            "status": status,
            "evidence": row["evidence"] if status in {"tested_no_issue", "rejected"} else [],
            "blocker": row.get("blocker") if status in {"blocked", "partial"} else None,
            "ledger_line": line,
        }
    if not latest:
        raise ValueError(f"{path.name} has no coverage events")
    return latest


def closeout_index(runs_dir: Path, contains: str, records_dir: Path | None = None) -> dict[str, Any]:
    runs, issues = [], []
    needle = contains.casefold()
    directories = sorted(runs_dir.iterdir(), reverse=True) if runs_dir.exists() else []
    for run in directories:
        if run.is_symlink() or not run.is_dir():
            continue
        try:
            try:
                _read(_artifact(run, CLOSEOUT))
            except FileNotFoundError:
                continue
            coverage = _coverage_rows(_artifact(run, COVERAGE))
            cells = [
                row for row in coverage.values()
                if row["status"] != "candidate"
                and any(needle in row[key].casefold() for key in ("component", "surface", "invariant"))
            ]
            if needle and not cells:
                continue
            try:
                validation = _read_json(_artifact(run, Path("artifacts/workflow-validation.json")))
            except FileNotFoundError:
                validation = {}
            entry = {
                "snapshot": _snapshot(run),
                "workflow_validation": validation.get("result"),
                "closeout": str(run / CLOSEOUT),
                "coverage_ledger": str(run / COVERAGE),
                "cells": cells,
            }
            runs.append(entry)
            if records_dir is not None:
                record = records_dir / f"{run.name}.json"
                if record.exists() or record.is_symlink():
                    entry["review"] = review_preflight(run, record)
                    entry["review_triage"] = preflight_triage(entry["review"])
        except (OSError, ValueError) as exc:
            issues.append({"run": run.name, "error": str(exc)})
    return {"schema_version": 1, "runs": runs, "issues": issues}


def review_preflight(run: Path, record: Path | None) -> dict[str, Any]:
    snapshot = _snapshot(run)
    if record is None:
        return {
            "schema_version": 2,
            "snapshot": snapshot,
            "checks": {
                name: {"status": "unknown", "note": "", "references": []}
                for name in PREFLIGHT_CHECKS
            },
            "flow": [],
        }

    review = _read_json(record)
    if (
        set(review) != {"schema_version", "snapshot", "checks", "flow"}
        or type(review["schema_version"]) is not int
        or review["schema_version"] not in (1, 2)
    ):
        raise ValueError("expected a schema version 1 or 2 preflight record")
    if review["snapshot"] != snapshot:
        raise ValueError("preflight record does not match this run snapshot")
    checks = review["checks"]
    expected_checks = LEGACY_PREFLIGHT_CHECKS if review["schema_version"] == 1 else PREFLIGHT_CHECKS
    if not isinstance(checks, dict) or set(checks) != set(expected_checks):
        raise ValueError(f"preflight record must contain all {len(expected_checks)} version {review['schema_version']} checks")
    for name, check in checks.items():
        if not isinstance(check, dict) or set(check) != {"status", "note", "references"}:
            raise ValueError(f"{name} must contain status, note, and references")
        status = check["status"]
        if status not in ("unknown", "confirmed", "ruled_out"):
            raise ValueError(f"{name} has an invalid status")
        if not isinstance(check["note"], str) or not _references(check["references"]):
            raise ValueError(f"{name} has an invalid note or reference")
        if status != "unknown" and (not _nonempty(check["note"]) or not check["references"]):
            raise ValueError(f"{name} needs a note and reference for a conclusion")

    flow = review["flow"]
    if not isinstance(flow, list):
        raise ValueError("flow must be a list")
    fields = ("from", "to", "role", "configuration", "outcome")
    for index, step in enumerate(flow, 1):
        label = f"flow step {index}"
        if not isinstance(step, dict) or set(step) != {*fields, "status", "references", "receipt"}:
            raise ValueError(
                f"{label} must contain from, to, role, configuration, outcome, status, references, and receipt"
            )
        if any(not _nonempty(step[key]) for key in fields) or not _references(step["references"]):
            raise ValueError(f"{label} has an empty field or invalid references")
        status = step["status"]
        if status not in ("observed_execution", "observed_source", "inferred", "unknown"):
            raise ValueError(f"{label} has an invalid status")
        if status in ("observed_execution", "observed_source") and not step["references"]:
            raise ValueError(f"{label} needs a reference for an observation")
        if status == "observed_execution":
            if not _nonempty(step["receipt"]):
                raise ValueError(f"{label} needs an execution receipt")
            receipt = Path(step["receipt"])
            if len(receipt.parts) < 2 or receipt.parts[0] != "artifacts":
                raise ValueError(f"{label} receipt must be relative to the run under artifacts/")
            if not _read(_artifact(run, receipt)).strip():
                raise ValueError(f"{label} receipt is empty")
        elif step["receipt"] is not None:
            raise ValueError(f"{label} receipt must be null for {status}")
    return review


def preflight_triage(review: dict[str, Any]) -> dict[str, Any]:
    """Prioritize a saved review without treating it as finding evidence."""
    checks = review["checks"]
    blockers = [
        name for name, status in PREFLIGHT_BLOCKING_STATUSES.items()
        if checks.get(name, {}).get("status") == status
    ]
    unresolved = [
        name for name in PREFLIGHT_CHECKS
        if checks.get(name, {}).get("status", "unknown") == "unknown"
    ]
    decision = "defer" if blockers else "needs_evidence" if unresolved else "continue_review"
    return {"decision": decision, "blocking_checks": blockers, "unknown_checks": unresolved}


def replay_usage(root: Path) -> dict[str, Any]:
    report = _read_json(root / "paired-report.json")
    if report.get("schema_version") != 1 or not isinstance(report.get("arms"), dict):
        raise ValueError("expected a schema version 1 paired replay report")
    fixtures = report.get("input_digests")
    trials = report.get("runs_per_fixture")
    if not isinstance(fixtures, dict) or not fixtures or any(
        not re.fullmatch(r"[a-z0-9][a-z0-9-]*", name) for name in fixtures
    ):
        raise ValueError("paired replay report must name its input fixtures")
    if type(trials) is not int or trials < 1:
        raise ValueError("paired replay report must specify runs_per_fixture")
    arms = {}
    for arm in ("old", "new"):
        summary = report["arms"].get(arm)
        if not isinstance(summary, dict) or not isinstance(summary.get("metrics"), dict):
            raise ValueError(f"paired replay report is missing the {arm} arm or its metrics")
        phases: dict[str, dict[str, int]] = defaultdict(lambda: {"tokens": 0, "receipts": 0})
        for _, _, trial_dir in _replay_trial_dirs(root, arm, fixtures, trials):
            _read_trial_usage(root, trial_dir / "usage", phases)
        total = sum(phase["tokens"] for phase in phases.values()) if phases else None
        arms[arm] = {
            "reported_total_tokens": summary.get("total_tokens"),
            "tokens_from_saved_receipts": total,
            "lane_budgets": summary.get("lane_counts"),
            "metrics": summary["metrics"],
            "phases": dict(phases),
        }
    return {
        "schema_version": 1,
        "input_digests": fixtures,
        "runs_per_fixture": trials,
        "trial_seeds": report.get("trial_seeds"),
        "arms": arms,
    }


def _replay_trial_dirs(
    root: Path, arm: str, fixtures: dict[str, Any], trials: int,
) -> Iterator[tuple[str, int, Path]]:
    for fixture in sorted(fixtures):
        fixture_dir = _artifact(root, Path(arm, fixture, "run")).parent
        for trial_dir in sorted(fixture_dir.glob("run-*")):
            match = re.fullmatch(r"run-([0-9]+)", trial_dir.name)
            if match is None:
                continue
            trial = int(match[1])
            if 1 <= trial <= trials and trial_dir.name == f"run-{trial:02d}":
                yield fixture, trial, trial_dir


def _read_trial_usage(root: Path, usage_dir: Path, phases: dict[str, dict[str, int]]) -> None:
    _artifact(root, usage_dir.relative_to(root) / "usage.json")
    for path in sorted(usage_dir.rglob("usage.json")):
        relative = path.relative_to(root)
        usage = _read_json(_artifact(root, relative))
        tokens = usage.get("total_tokens")
        if type(tokens) is not int or tokens < 0:
            raise ValueError(f"{relative} has an invalid total_tokens")
        phase_path = path.relative_to(usage_dir)
        # The first directory is the phase in the saved replay layout.
        phase = phase_path.parts[0] if len(phase_path.parts) > 1 else "(unattributed)"
        phases[phase]["tokens"] += tokens
        phases[phase]["receipts"] += 1


def _replay_trial_metadata(
    root: Path, arm: str, report: dict[str, Any],
) -> dict[tuple[str, int], dict[str, Any]]:
    trials = {}
    for fixture, trial, directory in _replay_trial_dirs(
        root, arm, report["input_digests"], report["runs_per_fixture"],
    ):
        label = f"{fixture}/{directory.name}"
        score_files = []
        for name in ("score.json", "error.json"):
            path = _artifact(root, (directory / name).relative_to(root))
            if path.exists() or path.is_symlink():
                score_files.append(path)
        if len(score_files) != 1:
            raise ValueError(f"{label} needs exactly one saved score or error receipt")
        score_path = score_files[0]
        score = _read_json(score_path)
        if (
            score.get("fixture") != fixture or score.get("implementation") != arm
            or score.get("trial_seed") != report["trial_seeds"][trial - 1]
        ):
            raise ValueError(f"{label} score does not match the paired report")
        lane_budget = score.get("lane_budget")
        if type(lane_budget) is not int or lane_budget not in report["arms"][arm]["lane_budgets"]:
            raise ValueError(f"{label} has an unverifiable lane budget")
        folder = "model-attempts" if score_path.name == "score.json" else "model-failure"
        receipt_path = (directory / folder / "phase-receipt.json").relative_to(root)
        receipt_dir = _artifact(root, receipt_path).parent
        routes = set()
        for path in receipt_dir.rglob("phase-receipt.json"):
            receipt = _read_json(_artifact(root, path.relative_to(root)))
            fields = ("phase", "role", "runner", "provider", "model")
            if receipt.get("schema_version") != 1 or any(not _nonempty(receipt.get(key)) for key in fields):
                raise ValueError(f"{path.relative_to(root)} has an incomplete model route")
            routes.add(tuple(receipt[key] for key in fields))
        if not routes:
            raise ValueError(f"{label} has no saved model routes")
        trials[fixture, trial] = {"lane_budget": lane_budget, "routes": routes}
    expected = len(report["input_digests"]) * report["runs_per_fixture"]
    if len(trials) != expected:
        raise ValueError(f"expected {expected} saved trials for the {arm} arm, found {len(trials)}")
    return trials


def _token_comparison(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    totals = [arm["reported_total_tokens"] for arm in (baseline, current)]
    if any(
        type(total) is not int or total < 0 or total != arm["tokens_from_saved_receipts"]
        for total, arm in zip(totals, (baseline, current))
    ):
        return {
            "status": "unavailable",
            "reason": "saved token receipts do not reconcile with both reported totals",
        }
    phases = {}
    for phase in sorted(baseline["phases"].keys() | current["phases"].keys()):
        before = baseline["phases"].get(phase, {}).get("tokens", 0)
        after = current["phases"].get(phase, {}).get("tokens", 0)
        phases[phase] = {"baseline": before, "current": after, "change": after - before}
    return {
        "status": "reconciled", "baseline": totals[0], "current": totals[1],
        "change": totals[1] - totals[0], "phases": phases,
    }


def compare_replays(baseline_dir: Path, current_dir: Path, arm: str) -> dict[str, Any]:
    baseline, current = replay_usage(baseline_dir), replay_usage(current_dir)
    issues = []
    for label, report in (("baseline", baseline), ("current", current)):
        if any(
            not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest)
            for digest in report["input_digests"].values()
        ):
            issues.append(f"{label} has invalid fixture digests")
        seeds = report["trial_seeds"]
        if (
            not isinstance(seeds, list) or len(seeds) != report["runs_per_fixture"]
            or any(type(seed) is not int for seed in seeds) or len(set(seeds)) != len(seeds)
        ):
            issues.append(f"{label} is missing distinct trial seeds for its trials")
        lanes = report["arms"][arm]["lane_budgets"]
        if not isinstance(lanes, list) or not lanes or any(type(lane) is not int or lane < 0 for lane in lanes):
            issues.append(f"{label} is missing lane budgets for the {arm} arm")
    for field in ("input_digests", "runs_per_fixture", "trial_seeds"):
        if baseline[field] != current[field]:
            issues.append(f"{field} differs between reports")
    baseline_arm, current_arm = baseline["arms"][arm], current["arms"][arm]
    if baseline_arm["lane_budgets"] != current_arm["lane_budgets"]:
        issues.append(f"lane budgets differ for the {arm} arm")
    if not issues:
        trial_data = []
        for label, directory, report in (("baseline", baseline_dir, baseline), ("current", current_dir, current)):
            try:
                trial_data.append(_replay_trial_metadata(directory, arm, report))
            except (OSError, ValueError) as exc:
                issues.append(f"{label}: {exc}")
        if len(trial_data) == 2:
            for (fixture, trial), previous in trial_data[0].items():
                if previous != trial_data[1][fixture, trial]:
                    issues.append(f"{fixture}/run-{trial:02d} has different model routes or lane budget")

    result: dict[str, Any] = {
        "schema_version": 1, "arm": arm, "comparable": not issues, "issues": issues,
    }
    if issues:
        return result
    before = baseline_arm["metrics"].get("false_positive_rejection")
    after = current_arm["metrics"].get("false_positive_rejection")
    if all(type(rate) in (int, float) and 0 <= rate <= 1 for rate in (before, after)):
        result["reported_false_positive_rejection"] = {
            "baseline": before,
            "current": after,
            "change_percentage_points": round(100 * (after - before), 8),
        }
    else:
        result["reported_false_positive_rejection"] = None
    result["tokens"] = _token_comparison(baseline_arm, current_arm)
    return result


def _run_command(args: argparse.Namespace) -> None:
    try:
        if args.review_command == "closeouts":
            result = closeout_index(args.runs_dir, args.contains, args.records_dir)
        elif args.review_command == "preflight":
            candidate = args.runs_dir / args.run
            if candidate.is_symlink():
                raise ValueError("the run directory must not be a symlink")
            run = candidate.resolve(strict=True)
            if run.parent != args.runs_dir.resolve() or run.name != args.run:
                raise ValueError("use a run directory name from the configured runs directory")
            review = review_preflight(run, args.record)
            result = (
                {"schema_version": 1, "snapshot": review["snapshot"], "triage": preflight_triage(review)}
                if args.triage else review
            )
        elif args.review_command == "replay-usage":
            result = replay_usage(args.replay_dir.resolve(strict=True))
        else:
            result = compare_replays(
                args.baseline.resolve(strict=True), args.current.resolve(strict=True), args.arm,
            )
    except (OSError, ValueError) as exc:
        raise SystemExit(f"error: {exc}") from exc
    print(json.dumps(result, indent=2, sort_keys=True))
    if result.get("issues"):
        raise SystemExit(2)


def register_review_commands(subparsers: Any, *, runs_dir: Path) -> None:
    review = subparsers.add_parser("review", help="inspect and annotate existing local audit artifacts")
    commands = review.add_subparsers(dest="review_command", required=True)
    closeouts = commands.add_parser("closeouts", help="index reported coverage results and gaps")
    closeouts.add_argument("--contains", default="", help="filter by component, surface, or invariant")
    closeouts.add_argument("--records-dir", type=Path, help="directory of reviewer files named <run>.json")
    preflight = commands.add_parser("preflight", help="print or validate a snapshot-bound reviewer record")
    preflight.add_argument("run", help="run directory name from the configured runs directory")
    preflight.add_argument("--record", type=Path, help="validate an edited preflight JSON file")
    preflight.add_argument("--triage", action="store_true", help="summarize cheap-first blockers and unknowns")
    replay = commands.add_parser("replay-usage", help="summarize token receipts from a saved paired report")
    replay.add_argument("replay_dir", type=Path, help="directory containing paired-report.json")
    compare = commands.add_parser(
        "replay-compare", help="compare two saved reports with matching trial inputs",
    )
    compare.add_argument("baseline", type=Path, help="baseline directory containing paired-report.json")
    compare.add_argument("current", type=Path, help="current directory containing paired-report.json")
    compare.add_argument(
        "--arm", choices=("old", "new"), default="new",
        help="same report arm to compare (default: new)",
    )
    review.set_defaults(runs_dir=runs_dir, func=_run_command)

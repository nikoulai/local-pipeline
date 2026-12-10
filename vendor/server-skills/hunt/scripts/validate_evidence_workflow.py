#!/usr/bin/env python3
"""Validate the evidence-first Web3 handoff produced by the hunt generator."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import stat
import sys
from typing import Any


REQUIRED_MARKDOWN = (
    "THREAT_MODEL.md",
    "COMPONENTS.md",
    "GOALS.md",
    "TRIED.md",
    "CLOSEOUT.md",
    "FINDINGS.md",
)
MANDATORY_CLAIM_GATES = {
    "mechanism", "attacker_control", "target_equivalence",
    "production_reachability", "impact", "scope", "exploit_poc",
    "negative_control",
}
MAX_ARTIFACT_BYTES = 5 * 1024 * 1024


def text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def string_list(value: Any) -> bool:
    return (
        isinstance(value, list)
        and bool(value)
        and all(isinstance(item, str) and item.strip() for item in value)
    )


def read_file(path: Path, errors: list[str]) -> str | None:
    try:
        info = path.lstat()
    except OSError:
        errors.append(f"missing {path.name}")
        return None
    if not stat.S_ISREG(info.st_mode):
        errors.append(f"{path.name} must be a regular file, not a link or special file")
        return None
    if info.st_size > MAX_ARTIFACT_BYTES:
        errors.append(f"{path.name} exceeds {MAX_ARTIFACT_BYTES} bytes")
        return None
    try:
        return path.read_text(errors="replace")
    except OSError as exc:
        errors.append(f"cannot read {path.name}: {exc}")
        return None


def read_jsonl(path: Path, errors: list[str]) -> list[dict[str, Any]]:
    content = read_file(path, errors)
    if content is None:
        return []
    rows: list[dict[str, Any]] = []
    for line_number, raw in enumerate(content.splitlines(), 1):
        if not raw.strip():
            continue
        try:
            value = json.loads(raw)
        except json.JSONDecodeError as exc:
            errors.append(f"{path.name}:{line_number}: invalid JSON: {exc.msg}")
            continue
        if not isinstance(value, dict):
            errors.append(f"{path.name}:{line_number}: row must be an object")
            continue
        value["_line"] = line_number
        rows.append(value)
    return rows


def validate_claims(path: Path, errors: list[str]) -> dict[str, Any]:
    """Validate the portable claim envelope; huntctl recomputes full semantics."""
    content = read_file(path, errors)
    if content is None:
        return {"claims": 0, "eligible": 0, "dispositions": {}}
    try:
        value = json.loads(content)
    except json.JSONDecodeError as exc:
        errors.append(f"{path.name}: invalid JSON: {exc.msg}")
        return {"claims": 0, "eligible": 0, "dispositions": {}}
    fields = {"schema_version", "evaluation_mode", "claims"}
    if not isinstance(value, dict) or set(value) != fields or value.get("schema_version") != 1:
        errors.append(f"{path.name}: must be a schema_version=1 object with exactly {sorted(fields)}")
        return {"claims": 0, "eligible": 0, "dispositions": {}}
    if value.get("evaluation_mode") not in {"bounty", "source_audit"}:
        errors.append(f"{path.name}: invalid evaluation_mode")
    claims = value.get("claims")
    if not isinstance(claims, list):
        errors.append(f"{path.name}: claims must be a list")
        return {"claims": 0, "eligible": 0, "dispositions": {}}
    seen: set[str] = set()
    dispositions: dict[str, int] = {}
    for index, claim in enumerate(claims):
        source = f"{path.name}:claims[{index}]"
        if not isinstance(claim, dict):
            errors.append(f"{source}: claim must be an object")
            continue
        claim_id = text(claim.get("id"))
        if not claim_id or claim_id in seen:
            errors.append(f"{source}: id must be non-empty and unique")
        seen.add(claim_id)
        gates = claim.get("gates")
        if not isinstance(gates, dict) or set(gates) != MANDATORY_CLAIM_GATES:
            errors.append(f"{source}: gates must cover every mandatory claim gate")
        else:
            for name, gate in gates.items():
                if not isinstance(gate, dict) or gate.get("status") not in {"pass", "fail", "unknown"}:
                    errors.append(f"{source}: gate {name} has no valid status")
        disposition = text(claim.get("disposition"))
        if disposition not in {
            "eligible_finding", "defensive_hardening", "needs_live",
            "insufficient_evidence", "rejected",
        }:
            errors.append(f"{source}: invalid disposition")
        else:
            dispositions[disposition] = dispositions.get(disposition, 0) + 1
    return {
        "claims": len(claims),
        "eligible": dispositions.get("eligible_finding", 0),
        "dispositions": dispositions,
    }


def require_fields(row: dict[str, Any], fields: tuple[str, ...], source: str,
                   errors: list[str]) -> bool:
    missing = [field for field in fields if not text(row.get(field))]
    if missing:
        errors.append(f"{source}: missing non-empty {', '.join(missing)}")
        return False
    return True


def event_groups(rows: list[dict[str, Any]], filename: str,
                 errors: list[str]) -> dict[str, list[dict[str, Any]]]:
    groups: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        line = row.get("_line", "?")
        event_id = text(row.get("id"))
        if not event_id:
            errors.append(f"{filename}:{line}: missing non-empty id")
            continue
        groups.setdefault(event_id, []).append(row)
    return groups


def validate_coverage(path: Path, errors: list[str]) -> dict[str, Any]:
    rows = read_jsonl(path, errors)
    if not rows:
        errors.append("COVERAGE.jsonl: at least one coverage event is required")
        return {"events": 0, "cells": 0, "terminal": {}}
    allowed = {"planned", "tested_no_issue", "candidate", "rejected", "blocked", "partial"}
    terminal = allowed - {"planned"}
    groups = event_groups(rows, path.name, errors)
    counts: dict[str, int] = {}
    for event_id, events in groups.items():
        for row in events:
            source = f"{path.name}:{row.get('_line', '?')}"
            require_fields(row, ("component", "surface", "invariant", "status"), source, errors)
            status = text(row.get("status"))
            if status not in allowed:
                errors.append(f"{source}: invalid status {status!r}")
            if not isinstance(row.get("evidence"), list) or not all(isinstance(item, str) for item in row["evidence"]):
                errors.append(f"{source}: evidence must be a string array")
        if text(events[0].get("status")) != "planned":
            errors.append(f"{path.name}: cell {event_id!r} must start with planned")
        final = events[-1]
        status = text(final.get("status"))
        if status not in terminal:
            errors.append(f"{path.name}: cell {event_id!r} has no terminal event")
            continue
        counts[status] = counts.get(status, 0) + 1
        evidence = final.get("evidence")
        if status in {"tested_no_issue", "candidate", "rejected"} and not string_list(evidence):
            errors.append(f"{path.name}: terminal {status} cell {event_id!r} needs evidence")
        if status in {"blocked", "partial"}:
            if not text(final.get("blocker")) or not text(final.get("next_test")):
                errors.append(f"{path.name}: terminal {status} cell {event_id!r} needs blocker and next_test")
    return {"events": len(rows), "cells": len(groups), "terminal": counts}


def validate_portfolio(path: Path, errors: list[str]) -> dict[str, Any]:
    rows = read_jsonl(path, errors)
    if not rows:
        errors.append("APPROACHES.jsonl: at least one approach event is required")
        return {"events": 0, "approaches": 0, "terminal": {}}
    allowed = {"unexplored", "active", "blocked", "partial", "confirmed", "closed"}
    terminal = {"blocked", "partial", "confirmed", "closed"}
    groups = event_groups(rows, path.name, errors)
    counts: dict[str, int] = {}
    for event_id, events in groups.items():
        for row in events:
            source = f"{path.name}:{row.get('_line', '?')}"
            require_fields(row, ("family", "mechanism", "surface", "status"), source, errors)
            status = text(row.get("status"))
            if status not in allowed:
                errors.append(f"{source}: invalid status {status!r}")
            if not isinstance(row.get("evidence"), list) or not all(isinstance(item, str) for item in row["evidence"]):
                errors.append(f"{source}: evidence must be a string array")
        final = events[-1]
        status = text(final.get("status"))
        if status not in terminal:
            errors.append(f"{path.name}: approach {event_id!r} has no terminal event")
            continue
        counts[status] = counts.get(status, 0) + 1
        if status in {"blocked", "partial"} and (
            not text(final.get("blocker")) or not text(final.get("next_test"))
        ):
            errors.append(f"{path.name}: terminal {status} approach {event_id!r} needs blocker and next_test")
    return {"events": len(rows), "approaches": len(groups), "terminal": counts}


def validate_leads(path: Path, errors: list[str]) -> dict[str, Any]:
    rows = read_jsonl(path, errors)
    allowed = {"hypothesis", "testing", "candidate", "rejected", "blocked", "needs_live"}
    terminal = {"candidate", "rejected", "blocked", "needs_live"}
    groups = event_groups(rows, path.name, errors)
    counts: dict[str, int] = {}
    for event_id, events in groups.items():
        for row in events:
            source = f"{path.name}:{row.get('_line', '?')}"
            require_fields(row, ("surface", "invariant", "status"), source, errors)
            status = text(row.get("status"))
            if status not in allowed:
                errors.append(f"{source}: invalid status {status!r}")
            for field in ("evidence", "counterevidence"):
                if not isinstance(row.get(field), list) or not all(isinstance(item, str) for item in row[field]):
                    errors.append(f"{source}: {field} must be a string array")
        final = events[-1]
        status = text(final.get("status"))
        if status not in terminal:
            errors.append(f"{path.name}: lead {event_id!r} has no terminal event")
            continue
        counts[status] = counts.get(status, 0) + 1
        if status in {"candidate", "rejected"} and not string_list(final.get("evidence")):
            errors.append(f"{path.name}: terminal {status} lead {event_id!r} needs evidence")
        if status in {"blocked", "needs_live"} and (
            not text(final.get("blocker")) or not text(final.get("next_test"))
        ):
            errors.append(f"{path.name}: terminal {status} lead {event_id!r} needs blocker and next_test")
    return {"events": len(rows), "leads": len(groups), "terminal": counts}


def validate(root: Path) -> dict[str, Any]:
    errors: list[str] = []
    try:
        root_info = root.lstat()
    except OSError:
        root_info = None
    if root_info is None or not stat.S_ISDIR(root_info.st_mode):
        errors.append("audit-output must be an existing real directory")
        return {
            "schema_version": 1,
            "result": "failed",
            "audit_output": str(root),
            "summary": {},
            "errors": errors,
        }
    for filename in REQUIRED_MARKDOWN:
        path = root / filename
        content = read_file(path, errors)
        if content is not None and not content.strip():
            errors.append(f"{filename} is empty")
    summary = {
        "coverage": validate_coverage(root / "COVERAGE.jsonl", errors),
        "approaches": validate_portfolio(root / "APPROACHES.jsonl", errors),
        "leads": validate_leads(root / "LEADS.jsonl", errors),
        "claims": validate_claims(root / "CLAIMS.json", errors),
    }
    return {
        "schema_version": 1,
        "result": "passed" if not errors else "failed",
        "audit_output": str(root),
        "summary": summary,
        "errors": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("audit_output", type=Path)
    args = parser.parse_args()
    result = validate(args.audit_output.absolute())
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["result"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Persistent target discovery, history, packaging, and sequential scheduling.

This controller never submits findings and never broadens program scope.  It starts
only one bounded hunt at a time, delegates scope resolution to huntctl, and keeps an
independent registry so unchanged commits are not audited repeatedly.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import time
from typing import Any, Iterable
import urllib.parse


USER_HOME = Path.home()
BASE = Path(os.environ.get("WEB3_HUNTER_ROOT", USER_HOME / ".local/share/web3-hunter")).expanduser()
LOCAL_MODE = os.environ.get("WEB3_HUNTER_LOCAL", "0") == "1"
SCRIPT_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = BASE / "config" / "evergreen.json"
DB_PATH = BASE / "state" / "evergreen.sqlite3"
REQUESTS = BASE / "requests"
RUNS = BASE / "runs"
MANIFESTS = BASE / "manifests"
EXPORTS = BASE / "exports"
LOCK = BASE / ".hunt.lock"
DISCOVERY_LOCK = BASE / ".discovery.lock"
HUNTCTL = Path(os.environ.get("HUNTCTL_BIN", SCRIPT_ROOT / "bin" / "huntctl.py")).expanduser()
L1_RUNNER = SCRIPT_ROOT / "bin" / "hunt_l1_static.py"
CLAUDE = Path(os.environ.get("CLAUDE_BIN") or shutil.which("claude") or "/usr/bin/claude").expanduser()
TELEGRAM_CONFIG = BASE / "config" / "telegram.env"
SKILL_LOCK = USER_HOME / ".agents" / ".skill-lock.json"
SKILL_SCOUT_ROOT = BASE / "state" / "skill-scout"
DISCOVERY_ROOT = BASE / "state" / "discovery"
TERMINAL_STATES = {
    "ready_for_human_review", "verification_failed", "failed", "cancelled",
    "complete", "quarantined", "blocked", "ineligible", "adapter_redirected",
}
ACTIVE_STATES = {"intake_running", "scope_resolved", "running"}
REQUEST_RE = re.compile(r"^[0-9a-f]{12}$")
PACKAGE_RE = re.compile(r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)@([A-Za-z0-9_.-]+)$")


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def load_json(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return default


def atomic_text(path: Path, value: str, mode: int = 0o640) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(value)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def atomic_json(path: Path, value: Any, mode: int = 0o640) -> None:
    atomic_text(path, json.dumps(value, indent=2, sort_keys=True) + "\n", mode)


def config() -> dict[str, Any]:
    value = load_json(CONFIG_PATH)
    if not isinstance(value, dict) or value.get("schema_version") != 1:
        raise SystemExit(f"invalid evergreen configuration: {CONFIG_PATH}")
    return value


def connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    db = sqlite3.connect(DB_PATH, timeout=30)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA foreign_keys=ON")
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS settings (
          key TEXT PRIMARY KEY,
          value TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS targets (
          id INTEGER PRIMARY KEY,
          scope_url TEXT NOT NULL UNIQUE,
          platform TEXT NOT NULL,
          program_name TEXT NOT NULL,
          language TEXT NOT NULL DEFAULT 'unknown',
          target_kind TEXT NOT NULL DEFAULT 'unknown',
          repository_url TEXT,
          latest_commit TEXT,
          scope_hash TEXT,
          state TEXT NOT NULL DEFAULT 'queued',
          priority INTEGER NOT NULL DEFAULT 100,
          reason TEXT,
          kyc_required INTEGER NOT NULL DEFAULT 0,
          deposit_required INTEGER NOT NULL DEFAULT 0,
          public_source INTEGER NOT NULL DEFAULT 0,
          attempts INTEGER NOT NULL DEFAULT 0,
          request_id TEXT,
          last_run_at TEXT,
          next_eligible_at TEXT,
          discovered_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          metadata_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE INDEX IF NOT EXISTS idx_targets_schedule
          ON targets(state, priority, next_eligible_at, discovered_at);
        CREATE TABLE IF NOT EXISTS audits (
          request_id TEXT PRIMARY KEY,
          target_id INTEGER REFERENCES targets(id),
          scope_url TEXT,
          program_name TEXT,
          repository_url TEXT,
          commit_hash TEXT,
          scoped_hash TEXT,
          adapter TEXT,
          language TEXT,
          state TEXT,
          phase TEXT,
          run_dir TEXT,
          started_at TEXT,
          updated_at TEXT,
          has_lead INTEGER NOT NULL DEFAULT 0,
          has_poc INTEGER NOT NULL DEFAULT 0,
          judge_gate TEXT,
          failure_class TEXT,
          bundle_path TEXT,
          metadata_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE INDEX IF NOT EXISTS idx_audits_identity
          ON audits(repository_url, commit_hash, scoped_hash, state);
        CREATE TABLE IF NOT EXISTS component_coverage (
          id INTEGER PRIMARY KEY,
          audit_request_id TEXT NOT NULL REFERENCES audits(request_id),
          component TEXT NOT NULL,
          commit_hash TEXT,
          status TEXT NOT NULL,
          evidence TEXT,
          UNIQUE(audit_request_id, component)
        );
        CREATE TABLE IF NOT EXISTS skill_requests (
          token TEXT PRIMARY KEY,
          target_id INTEGER REFERENCES targets(id),
          package TEXT NOT NULL,
          publisher TEXT NOT NULL,
          reason TEXT,
          status TEXT NOT NULL,
          discovered_at TEXT NOT NULL,
          decided_at TEXT,
          metadata_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE IF NOT EXISTS events (
          id INTEGER PRIMARY KEY,
          created_at TEXT NOT NULL,
          kind TEXT NOT NULL,
          target_id INTEGER,
          request_id TEXT,
          detail TEXT NOT NULL
        );
        """
    )
    db.commit()
    return db


def event(db: sqlite3.Connection, kind: str, detail: str, *, target_id: int | None = None,
          request_id: str | None = None) -> None:
    db.execute(
        "INSERT INTO events(created_at,kind,target_id,request_id,detail) VALUES(?,?,?,?,?)",
        (utcnow(), kind, target_id, request_id, detail[:4000]),
    )


def platform_for(url: str, cfg: dict[str, Any] | None = None) -> str | None:
    cfg = cfg or config()
    try:
        parsed = urllib.parse.urlsplit(url)
        host = (parsed.hostname or "").lower()
    except ValueError:
        return None
    if parsed.scheme != "https" or parsed.username or parsed.password or parsed.port not in (None, 443):
        return None
    for item in cfg.get("platforms", []):
        if host in {str(value).lower() for value in item.get("hosts", [])}:
            return str(item.get("name"))
    return None


def safe_scope_url(url: str) -> str:
    value = url.strip()
    if len(value) > 2048 or any(ch.isspace() or ord(ch) < 32 for ch in value):
        raise ValueError("invalid scope URL")
    if not platform_for(value):
        raise ValueError("scope URL is not on an allowlisted official platform")
    parsed = urllib.parse.urlsplit(value)
    return urllib.parse.urlunsplit(("https", parsed.netloc.lower(), parsed.path.rstrip("/") or "/", parsed.query, ""))


def priority_for(language: str, target_kind: str, newly_updated: bool = False) -> int:
    language = language.lower()
    order = {"rust": 10, "cpp": 20, "c++": 20, "c": 20, "go": 30, "solidity": 50}
    score = order.get(language, 80)
    if target_kind in {"l1", "node", "consensus", "blockchain"}:
        score -= 5
    if newly_updated:
        score -= 2
    return max(score, 1)


def upsert_target(db: sqlite3.Connection, *, scope_url: str, program_name: str,
                  language: str = "unknown", target_kind: str = "unknown",
                  kyc_required: bool = False, deposit_required: bool = False,
                  public_source: bool = False, repository_url: str | None = None,
                  latest_commit: str | None = None,
                  metadata: dict[str, Any] | None = None, source: str = "discovery") -> int:
    url = safe_scope_url(scope_url)
    platform = platform_for(url)
    assert platform
    now = utcnow()
    state = "ineligible" if deposit_required or not public_source else "queued"
    reason = "deposit/stake/fee required" if deposit_required else (
        "no public source mapping" if not public_source else None
    )
    db.execute(
        """
        INSERT INTO targets(scope_url,platform,program_name,language,target_kind,
          repository_url,latest_commit,state,priority,reason,kyc_required,deposit_required,
          public_source,discovered_at,updated_at,metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(scope_url) DO UPDATE SET
          program_name=excluded.program_name,
          language=CASE WHEN excluded.language!='unknown' THEN excluded.language ELSE targets.language END,
          target_kind=CASE WHEN excluded.target_kind!='unknown' THEN excluded.target_kind ELSE targets.target_kind END,
          repository_url=COALESCE(excluded.repository_url,targets.repository_url),
          latest_commit=COALESCE(excluded.latest_commit,targets.latest_commit),
          kyc_required=excluded.kyc_required,
          deposit_required=excluded.deposit_required,
          public_source=excluded.public_source,
          priority=MIN(targets.priority,excluded.priority),
          state=CASE
            WHEN excluded.deposit_required=1 OR excluded.public_source=0 THEN 'ineligible'
            WHEN targets.state IN ('disabled','running','scheduled') THEN targets.state
            WHEN excluded.latest_commit IS NOT NULL AND targets.latest_commit IS NOT NULL
                 AND excluded.latest_commit != targets.latest_commit THEN 'queued'
            ELSE targets.state END,
          reason=CASE WHEN excluded.deposit_required=1 THEN 'deposit/stake/fee required'
                      WHEN excluded.public_source=0 THEN 'no public source mapping'
                      ELSE targets.reason END,
          updated_at=excluded.updated_at,
          metadata_json=excluded.metadata_json
        """,
        (url, platform, program_name[:200], language.lower(), target_kind.lower(),
         repository_url, latest_commit, state, priority_for(language, target_kind), reason,
         int(kyc_required), int(deposit_required), int(public_source), now, now,
         json.dumps({"source": source, **(metadata or {})}, sort_keys=True)),
    )
    row = db.execute("SELECT id FROM targets WHERE scope_url=?", (url,)).fetchone()
    assert row
    return int(row["id"])


def manifest_identity(manifest: dict[str, Any]) -> dict[str, Any]:
    authorization = manifest.get("authorization") if isinstance(manifest.get("authorization"), dict) else {}
    repository = manifest.get("repository") if isinstance(manifest.get("repository"), dict) else {}
    scope = manifest.get("scope") if isinstance(manifest.get("scope"), dict) else {}
    include = scope.get("include") if isinstance(scope.get("include"), list) else []
    exclude = scope.get("exclude") if isinstance(scope.get("exclude"), list) else []
    scoped_hash = hashlib.sha256(json.dumps({"include": include, "exclude": exclude}, sort_keys=True).encode()).hexdigest()
    adapter = str(manifest.get("adapter") or "")
    language = "solidity" if adapter == "evm-foundry" else str(manifest.get("language") or "unknown")
    return {
        "scope_url": authorization.get("source_url"),
        "program_name": manifest.get("name"),
        "repository_url": repository.get("url"),
        "commit_hash": repository.get("commit"),
        "scoped_hash": scoped_hash,
        "adapter": adapter,
        "language": language,
    }


def detect_run_evidence(run_dir: Path) -> tuple[bool, bool]:
    findings = run_dir / "repo" / "audit-output" / "FINDINGS.md"
    text = findings.read_text(errors="replace") if findings.is_file() else ""
    lowered = text.lower()
    has_lead = bool(text.strip()) and "no_surviving_candidates" not in lowered and any(
        marker in lowered for marker in (
            "status: needs_local", "status: candidate", "status: confirmed",
            "verdict: needs_local", "## candidate", "## finding",
        )
    )
    poc_root = run_dir / "repo" / "audit-tests"
    has_poc = poc_root.is_dir() and any(path.is_file() for path in poc_root.rglob("*"))
    return has_lead, has_poc


def classify_failure(state: dict[str, Any]) -> str | None:
    if str(state.get("state")) not in {"failed", "verification_failed"}:
        return None
    text = f"{state.get('phase','')} {state.get('error','')}".lower()
    run_dir = Path(str(state.get("run_dir") or ""))
    report = run_dir / "artifacts" / "generator-report.md"
    if report.is_file():
        try:
            text += " " + report.read_text(errors="replace")[-30000:].lower()
        except OSError:
            pass
    if any(word in text for word in (
        "http 402", "payment required", "insufficient balance",
        "credit balance too low", "billing or credits exhausted",
        "account entitlement is exhausted", "billing cycle to reset",
    )):
        return "provider_credits"
    if any(word in text for word in ("rate limit", "quota", "429", "usage limit", "overloaded")):
        return "provider_quota"
    if any(word in text for word in ("timeout", "temporarily", "connection", "network")):
        return "transient"
    if any(word in text for word in ("unsupported", "scope resolver", "ambiguous", "file scope")):
        return "scope_or_adapter"
    if "verification" in text or "build" in text or "compile" in text:
        return "local_verification"
    return "agent_or_pipeline"


def find_target_id(db: sqlite3.Connection, identity: dict[str, Any]) -> int | None:
    scope_url = identity.get("scope_url")
    if scope_url:
        row = db.execute("SELECT id FROM targets WHERE scope_url=?", (scope_url,)).fetchone()
        if row:
            return int(row["id"])
    repo = identity.get("repository_url")
    if repo:
        row = db.execute("SELECT id FROM targets WHERE repository_url=? ORDER BY id LIMIT 1", (repo,)).fetchone()
        if row:
            return int(row["id"])
    return None


def import_history(db: sqlite3.Connection) -> int:
    count = 0
    for path in sorted(REQUESTS.glob("*.json")):
        request = load_json(path)
        if not isinstance(request, dict):
            continue
        manifest_path: Path | None = None
        raw_manifest = str(request.get("manifest") or "")
        if raw_manifest:
            manifest_path = Path(raw_manifest)
        run_dir = Path(str(request.get("run_dir"))) if request.get("run_dir") else None
        if (not manifest_path or not manifest_path.is_file()) and run_dir:
            candidate = run_dir / "manifest.json"
            manifest_path = candidate if candidate.is_file() else None
        manifest = load_json(manifest_path, {}) if manifest_path else {}
        identity = manifest_identity(manifest) if isinstance(manifest, dict) and manifest else {
            "scope_url": request.get("target") if str(request.get("target", "")).startswith("https://") else None,
            "program_name": Path(str(request.get("target") or path.stem)).stem,
            "repository_url": None, "commit_hash": None, "scoped_hash": None,
            "adapter": None, "language": "unknown",
        }
        target_id = find_target_id(db, identity)
        if target_id is None and identity.get("scope_url") and platform_for(str(identity["scope_url"])):
            target_id = upsert_target(
                db,
                scope_url=str(identity["scope_url"]),
                program_name=str(identity.get("program_name") or path.stem),
                language=str(identity.get("language") or "unknown"),
                target_kind="unknown", public_source=bool(identity.get("repository_url")),
                repository_url=identity.get("repository_url"), source="history_import",
            )
            db.execute("UPDATE targets SET state='completed' WHERE id=? AND state='queued'", (target_id,))
        status = load_json(run_dir / "artifacts" / "status.json", {}) if run_dir else {}
        state = str(request.get("state") or status.get("state") or "unknown")
        phase = str(request.get("phase") or "unknown")
        has_lead, has_poc = detect_run_evidence(run_dir) if run_dir and run_dir.is_dir() else (False, False)
        db.execute(
            """
            INSERT INTO audits(request_id,target_id,scope_url,program_name,repository_url,
              commit_hash,scoped_hash,adapter,language,state,phase,run_dir,started_at,
              updated_at,has_lead,has_poc,judge_gate,failure_class,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(request_id) DO UPDATE SET
              target_id=COALESCE(excluded.target_id,audits.target_id),
              state=excluded.state,phase=excluded.phase,run_dir=excluded.run_dir,
              updated_at=excluded.updated_at,has_lead=excluded.has_lead,
              has_poc=excluded.has_poc,judge_gate=excluded.judge_gate,
              failure_class=excluded.failure_class,metadata_json=excluded.metadata_json
            """,
            (path.stem, target_id, identity.get("scope_url"), identity.get("program_name"),
             identity.get("repository_url"), identity.get("commit_hash"), identity.get("scoped_hash"),
             identity.get("adapter"), identity.get("language"), state, phase,
             str(run_dir) if run_dir else None, request.get("started_at"),
             request.get("updated_at") or utcnow(), int(has_lead), int(has_poc),
             request.get("judge_gate") or status.get("judge_gate"),
             classify_failure(request), json.dumps({"imported_from": str(path)}, sort_keys=True)),
        )
        count += 1
    db.commit()
    return count


def reconcile(db: sqlite3.Connection) -> None:
    import_history(db)
    cfg = config()
    retry_limit = int(cfg["scheduler"].get("transient_retries", 2))
    rows = db.execute("SELECT * FROM targets WHERE request_id IS NOT NULL AND state IN ('scheduled','running')").fetchall()
    for target in rows:
        request_id = str(target["request_id"])
        request = load_json(REQUESTS / f"{request_id}.json")
        if not isinstance(request, dict):
            continue
        state = str(request.get("state") or "unknown")
        if state in ACTIVE_STATES:
            db.execute("UPDATE targets SET state='running',updated_at=? WHERE id=?", (utcnow(), target["id"]))
            continue
        if state not in TERMINAL_STATES:
            continue
        failure = classify_failure(request)
        attempts = int(target["attempts"] or 0)
        remaining = request.get("remaining_components")
        if state == "adapter_redirected":
            next_state, reason = "queued", "scope resolver corrected the language adapter"
        elif state == "ready_for_human_review" and isinstance(remaining, list) and remaining:
            next_state = "queued"
            reason = f"component complete; {len(remaining)} component(s) remain"
        elif state == "ready_for_human_review":
            next_state, reason = "completed", "audit finished; review package pending or ready"
        elif failure == "provider_credits":
            next_state, reason = "quarantined", "provider_credits_exhausted"
        elif failure in {"provider_quota", "transient"} and attempts <= retry_limit:
            next_state, reason = "queued", failure
        elif state == "verification_failed":
            next_state, reason = "completed", "server verification deferred; package for local build"
        else:
            next_state, reason = "quarantined", failure or state
        db.execute(
            "UPDATE targets SET state=?,reason=?,request_id=NULL,last_run_at=?,updated_at=? WHERE id=?",
            (next_state, reason, utcnow(), utcnow(), target["id"]),
        )
        event(db, "target_reconciled", f"{request_id}: {state} -> {next_state} ({reason})",
              target_id=int(target["id"]), request_id=request_id)
        if next_state == "quarantined":
            notify(
                "Repeated hunt failure; scheduler moved on\n"
                f"Request: {request_id}\nTarget: {target['program_name']}\nReason: {reason}\n\n"
                f"Retry with guidance: /hunt_retry {request_id} <instruction>\n"
                f"Keep skipped: /hunt_skip {request_id}\nDisable target: /hunt_disable_target {request_id}"
            )
    db.commit()


def lock_busy() -> bool:
    LOCK.parent.mkdir(parents=True, exist_ok=True)
    LOCK.touch(exist_ok=True)
    with LOCK.open("r+") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        fcntl.flock(handle, fcntl.LOCK_UN)
    return False


def discovery_busy() -> bool:
    DISCOVERY_LOCK.parent.mkdir(parents=True, exist_ok=True)
    DISCOVERY_LOCK.touch(exist_ok=True)
    with DISCOVERY_LOCK.open("r+") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        fcntl.flock(handle, fcntl.LOCK_UN)
    return False


def disk_free_gb() -> float:
    return shutil.disk_usage(BASE).free / (1024 ** 3)


def paused(db: sqlite3.Connection) -> bool:
    row = db.execute("SELECT value FROM settings WHERE key='paused'").fetchone()
    return bool(row and row["value"] == "1")


def set_paused(db: sqlite3.Connection, value: bool) -> None:
    db.execute(
        "INSERT INTO settings(key,value,updated_at) VALUES('paused',?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at",
        ("1" if value else "0", utcnow()),
    )
    db.commit()


def telegram_config_value(key: str) -> str:
    """Read one value from the local Telegram config file."""
    try:
        for line in TELEGRAM_CONFIG.read_text().splitlines():
            if line.strip().startswith(f"{key}="):
                return line.split("=", 1)[1].strip().strip("\"'")
    except OSError:
        return ""
    return ""


def telegram_target() -> str | None:
    for env_name in ("TELEGRAM_CHAT_ID", "TELEGRAM_ALLOWED_USERS"):
        match = re.search(r"-?\d+", os.environ.get(env_name, ""))
        if match:
            return match.group(0)
    for key in ("TELEGRAM_ALLOWED_USERS", "TELEGRAM_CHAT_ID"):
        match = re.search(r"-?\d+", telegram_config_value(key))
        if match:
            return match.group(0)
    return None


def notify(message: str) -> bool:
    if LOCAL_MODE:
        log = BASE / "notifications.log"
        log.parent.mkdir(parents=True, exist_ok=True)
        with log.open("a", encoding="utf-8") as handle:
            handle.write(f"[{utcnow()}] {message}\n{'-' * 60}\n")
        print(message, flush=True)
        return True
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip() or telegram_config_value("TELEGRAM_BOT_TOKEN")
    target = telegram_target()
    if not token or not target:
        return False
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    body = urllib.parse.urlencode(
        {"chat_id": target, "text": message[:3900], "disable_web_page_preview": "true"}
    ).encode()
    try:
        import urllib.request

        with urllib.request.urlopen(
            urllib.request.Request(url, data=body, method="POST"), timeout=30
        ) as response:
            payload = json.loads(response.read().decode("utf-8", "replace"))
        return isinstance(payload, dict) and payload.get("ok") is True
    except Exception:
        return False


def installed_skill_receipt() -> dict[str, Any]:
    lock = load_json(SKILL_LOCK, {})
    skills = lock.get("skills", {}) if isinstance(lock, dict) else {}
    receipt: dict[str, Any] = {}
    if isinstance(skills, dict):
        for name, value in skills.items():
            if isinstance(value, dict):
                receipt[name] = {
                    "source": value.get("source"),
                    "sourceUrl": value.get("sourceUrl"),
                    "skillPath": value.get("skillPath"),
                    "skillFolderHash": value.get("skillFolderHash"),
                    "updatedAt": value.get("updatedAt"),
                }
    custom = USER_HOME / ".agents" / "skills" / "crypto-hunt"
    if custom.is_dir():
        digest = hashlib.sha256()
        for path in sorted(item for item in custom.rglob("*") if item.is_file() and not item.is_symlink()):
            digest.update(path.relative_to(custom).as_posix().encode() + b"\0")
            digest.update(path.read_bytes())
        receipt["crypto-hunt"] = {
            "source": "local-reviewed",
            "sourceUrl": None,
            "skillPath": "crypto-hunt/SKILL.md",
            "skillFolderHash": digest.hexdigest(),
            "updatedAt": dt.datetime.fromtimestamp(custom.stat().st_mtime, dt.timezone.utc).isoformat(),
        }
    return receipt


def run_json_command(command: list[str], *, cwd: Path, prompt: str, schema: dict[str, Any],
                     timeout: int, output_path: Path, tools: str) -> dict[str, Any]:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    schema_text = json.dumps(schema, separators=(",", ":"))
    env = os.environ.copy()
    env.update({"HOME": str(USER_HOME), "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")})
    for key in list(env):
        if key.startswith("ANTHROPIC_") or key.startswith("CLAUDE_CODE_"):
            env.pop(key, None)
    args = [
        *command, "-p", "--model", "sonnet", "--effort", "medium",
        "--restricted", "--safe-mode",
        "--strict-mcp-config", "--mcp-config", '{"mcpServers":{}}',
        "--tools", tools, "--allowedTools", tools,
        "--permission-mode", "dontAsk", "--permission-prompts", "none",
        "--no-session-persistence", "--output-format", "json",
        "--json-schema", schema_text, "--add-dir", str(cwd),
    ]
    with output_path.open("w") as handle:
        subprocess.run(args, cwd=cwd, env=env, input=prompt, text=True, stdout=handle,
                       stderr=subprocess.PIPE, timeout=timeout, check=True)
    raw = load_json(output_path)
    if isinstance(raw, dict) and raw.get("is_error"):
        detail = str(raw.get("result") or raw.get("error") or "provider returned an error")
        raise RuntimeError("Claude API error: " + detail[:1200])
    if isinstance(raw, dict) and isinstance(raw.get("structured_output"), dict):
        result = raw["structured_output"]
    elif isinstance(raw, dict) and isinstance(raw.get("result"), dict):
        result = raw["result"]
    elif isinstance(raw, dict):
        result = raw
    else:
        raise ValueError(f"invalid structured output in {output_path}")
    missing = [key for key in schema.get("required", []) if key not in result]
    if missing:
        raise ValueError("Claude response missing required fields: " + ", ".join(missing))
    return result


DISCOVERY_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "targets": {"type": "array", "items": {
            "type": "object",
            "properties": {
                "program_name": {"type": "string"}, "scope_url": {"type": "string"},
                "platform": {"type": "string"}, "language": {"type": "string"},
                "target_kind": {"type": "string"}, "repository_url": {"type": "string"},
                "latest_commit": {"type": "string"},
                "public_source": {"type": "boolean"}, "deposit_required": {"type": "boolean"},
                "kyc_required": {"type": "boolean"}, "live": {"type": "boolean"},
                "evidence": {"type": "array", "items": {"type": "string"}},
                "reason": {"type": "string"},
            },
            "required": ["program_name", "scope_url", "platform", "language", "target_kind",
                         "repository_url", "latest_commit", "public_source", "deposit_required", "kyc_required",
                         "live", "evidence", "reason"],
            "additionalProperties": False,
        }},
        "checked_platforms": {"type": "array", "items": {"type": "string"}},
        "notes": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["targets", "checked_platforms", "notes"],
    "additionalProperties": False,
}


def discovery_prompt(cfg: dict[str, Any]) -> str:
    platforms = [{"name": item["name"], "listing_urls": item.get("listing_urls", [])}
                 for item in cfg.get("platforms", [])]
    return f"""Find up to 24 currently live, public blockchain bug-bounty targets from the
official platform pages below. Use only official program, scope, resource, and official
repository pages as evidence. Prefer targets with the best research odds: recently launched
or updated, public source, bounded source scope, and security-critical consensus, node,
cryptography, state-transition, networking, storage, VM, bridge, lending, vault, liquidation,
oracle, or router code. Rank languages Rust first, C/C++ second, Go third, Solidity fourth.

Platforms:
{json.dumps(platforms, indent=2)}

Hard eligibility rules:
- Return the canonical official program scope URL, not a search result or article.
- The program must be live and accept public submissions.
- Set deposit_required=true for any deposit, stake, bond, token lock, paid membership,
  entry fee, or mandatory funded vault needed to submit. Do not treat KYC as a deposit.
- Set public_source=true only when primary evidence maps the target to a public repository.
- Exclude invite-only/private programs and targets whose testing permission is unclear.
- Use language rust, cpp, go, solidity, or unknown. Use target_kind l1, node, consensus,
  blockchain, smart_contract, or other.
- When a public repository is known, resolve its current default-branch commit as the full
  40-character Git SHA; otherwise return an empty latest_commit string.
- Evidence entries must be primary HTTPS URLs. Do not infer eligibility from snippets.

This is target discovery, not authorization to test live systems. Return JSON only."""


def discover(db: sqlite3.Connection) -> int:
    cfg = config()
    if lock_busy():
        return 0
    today = dt.datetime.now(dt.timezone.utc).date().isoformat()
    last = db.execute("SELECT value FROM settings WHERE key='last_discovery_date'").fetchone()
    if last and last["value"] == today:
        return 0
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    work = DISCOVERY_ROOT / stamp
    work.mkdir(parents=True, exist_ok=False)
    output = work / "targets.json"
    try:
        result = run_json_command([str(CLAUDE)], cwd=work, prompt=discovery_prompt(cfg),
                                  schema=DISCOVERY_SCHEMA, timeout=1200,
                                  output_path=output, tools="WebSearch,WebFetch")
    except Exception as exc:
        event(db, "discovery_failed", str(exc))
        db.commit()
        return 0
    added = 0
    for item in result.get("targets", []):
        if not isinstance(item, dict) or not item.get("live"):
            continue
        try:
            target_id = upsert_target(
                db, scope_url=str(item["scope_url"]), program_name=str(item["program_name"]),
                language=str(item["language"]), target_kind=str(item["target_kind"]),
                kyc_required=bool(item["kyc_required"]),
                deposit_required=bool(item["deposit_required"]),
                public_source=bool(item["public_source"]),
                repository_url=str(item.get("repository_url") or "") or None,
                latest_commit=str(item.get("latest_commit") or "") or None,
                metadata={"evidence": item.get("evidence"), "reason": item.get("reason"),
                          "discovery_artifact": str(output)}, source="daily_agent",
            )
            if str(item["language"]).lower() not in {"rust", "cpp", "c++", "c", "go", "solidity"}:
                db.execute(
                    "UPDATE targets SET state='ineligible',reason='unsupported or unresolved language',updated_at=? WHERE id=?",
                    (utcnow(), target_id),
                )
            event(db, "target_discovered", str(item.get("reason") or ""), target_id=target_id)
            added += 1
        except (ValueError, KeyError):
            continue
    db.commit()
    db.execute(
        "INSERT INTO settings(key,value,updated_at) VALUES('last_discovery_date',?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at",
        (today, utcnow()),
    )
    db.commit()
    generate_snapshots(db)
    return added


SKILL_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "queries": {"type": "array", "items": {"type": "string"}},
        "recommendations": {"type": "array", "items": {
            "type": "object",
            "properties": {
                "package": {"type": "string"}, "purpose": {"type": "string"},
                "publisher": {"type": "string"}, "installs": {"type": "integer"},
                "github_stars": {"type": "integer"}, "source_url": {"type": "string"},
                "applicability": {"type": "string"},
            },
            "required": ["package", "purpose", "publisher", "installs", "github_stars",
                         "source_url", "applicability"],
            "additionalProperties": False,
        }},
        "notes": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["queries", "recommendations", "notes"], "additionalProperties": False,
}


def skill_prompt(target: sqlite3.Row) -> str:
    return f"""Read `find-skills/SKILL.md` completely and use its
method to discover optional skills for this authorized source-only audit. Search skills.sh and
primary GitHub repository metadata. Do not install, update, execute, or recommend repo-local
instructions. Return only genuinely applicable specialist skills not already covered by the
baseline crypto/security bundle. Do not treat a skill as evidence about the target.

Target: {target['program_name']}
Language: {target['language']}
Kind: {target['target_kind']}
Platform: {target['platform']}
Scope URL: {target['scope_url']}

For each recommendation provide the exact `owner/repository@skill` package, install count,
GitHub stars, source URL, and a concrete applicability reason. Prefer 1,000+ installs and 100+
stars. An empty list is correct when no high-quality addition exists."""


def skill_scout(db: sqlite3.Connection, target: sqlite3.Row) -> None:
    cfg = config()
    frequency = str(cfg.get("skill_discovery", {}).get("frequency", "new_target"))
    if frequency == "never":
        return
    existing = db.execute(
        "SELECT 1 FROM events WHERE kind='skill_scout_complete' AND target_id=? LIMIT 1",
        (target["id"],),
    ).fetchone()
    if existing and frequency == "new_target":
        return
    work = SKILL_SCOUT_ROOT / f"{target['id']}-{int(time.time())}"
    work.mkdir(parents=True, exist_ok=False)
    scout_skill = USER_HOME / ".agents" / "skills" / "find-skills"
    if not (scout_skill / "SKILL.md").is_file():
        event(db, "skill_scout_failed", "find-skills is not installed", target_id=int(target["id"]))
        db.commit()
        return
    shutil.copytree(scout_skill, work / "find-skills", symlinks=False)
    output = work / "recommendations.json"
    try:
        result = run_json_command([str(CLAUDE)], cwd=work, prompt=skill_prompt(target),
                                  schema=SKILL_SCHEMA, timeout=900, output_path=output,
                                  tools="Read,Bash,WebSearch,WebFetch")
    except Exception as exc:
        event(db, "skill_scout_failed", str(exc), target_id=int(target["id"]))
        db.commit()
        return
    notes = " ".join(str(item) for item in result.get("notes", [])).lower()
    if any(marker in notes for marker in ("blocked:", "could not be read", "no searches were run")):
        event(db, "skill_scout_failed", notes[:2000], target_id=int(target["id"]))
        db.commit()
        return
    trusted = {str(item).lower() for item in cfg["skill_discovery"].get("trusted_publishers", [])}
    installed = installed_skill_receipt()
    for rec in result.get("recommendations", []):
        if not isinstance(rec, dict):
            continue
        package = str(rec.get("package") or "")
        match = PACKAGE_RE.fullmatch(package)
        if not match:
            continue
        owner, _repo, skill = match.groups()
        if skill in installed:
            continue
        metadata = {**rec, "scout_artifact": str(output)}
        if owner.lower() in trusted and int(rec.get("installs") or 0) >= int(cfg["skill_discovery"].get("min_installs", 1000)) and int(rec.get("github_stars") or 0) >= int(cfg["skill_discovery"].get("min_stars", 100)):
            if install_skill(package):
                event(db, "skill_auto_installed", package, target_id=int(target["id"]))
                continue
        token = hashlib.sha256(f"{target['id']}:{package}:{time.time_ns()}".encode()).hexdigest()[:12]
        db.execute(
            "INSERT OR IGNORE INTO skill_requests(token,target_id,package,publisher,reason,status,discovered_at,metadata_json) VALUES(?,?,?,?,?,'pending',?,?)",
            (token, target["id"], package, owner, str(rec.get("applicability") or "")[:1000], utcnow(), json.dumps(metadata, sort_keys=True)),
        )
        notify(
            "Optional audit skill needs approval\n"
            f"Target: {target['program_name']}\nPackage: {package}\n"
            f"Reason: {str(rec.get('applicability') or '')[:600]}\n\n"
            f"Approve: /hunt_skill_approve {token}\nReject: /hunt_skill_reject {token}\n"
            "The audit continues with existing skills."
        )
    event(db, "skill_scout_complete", str(output), target_id=int(target["id"]))
    db.commit()


def install_skill(package: str) -> bool:
    if not PACKAGE_RE.fullmatch(package):
        return False
    env = {"HOME": str(USER_HOME), "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")}
    try:
        npx = shutil.which("npx")
        if not npx:
            return False
        result = subprocess.run(
            [npx, "skills", "add", package, "-g", "-y"], env=env,
            text=True, capture_output=True, timeout=300, check=False,
        )
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def launch_target(db: sqlite3.Connection, target: sqlite3.Row) -> str:
    request_id = hashlib.sha256(f"{target['id']}:{time.time_ns()}".encode()).hexdigest()[:12]
    unit = f"web3-hunt-{request_id}"
    runtime = os.environ.get("XDG_RUNTIME_DIR", "")
    language = str(target["language"]).lower()
    if language == "solidity":
        command = [str(HUNTCTL), "run", "--request-id", request_id]
        guidance = str(target["reason"] or "").strip()
        if guidance and guidance not in {"unchanged re-audit after cooldown"}:
            guidance_root = BASE / "hunt-launcher" / "guidance"
            guidance_root.mkdir(parents=True, exist_ok=True, mode=0o750)
            guidance_path = guidance_root / f"{request_id}.txt"
            atomic_text(guidance_path, guidance + "\n", 0o600)
            command.extend(["--guidance-file", str(guidance_path)])
        try:
            metadata = json.loads(str(target["metadata_json"] or "{}"))
        except (TypeError, json.JSONDecodeError):
            metadata = {}
        parent_request = metadata.get("resume_parent_request") if isinstance(metadata, dict) else None
        if isinstance(parent_request, str) and re.fullmatch(r"[0-9a-f]{12}", parent_request):
            command.extend(["--parent-request", parent_request])
        command.append(str(target["scope_url"]))
    else:
        command = [str(L1_RUNNER), "--target-id", str(target["id"]), "--request-id", request_id]
    env = os.environ.copy()
    env.update({"HOME": str(USER_HOME), "WEB3_HUNTER_LOCAL": "1", "WEB3_HUNTER_ROOT": str(BASE)})
    if LOCAL_MODE:
        logs = BASE / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        log_path = logs / f"{request_id}.log"
        with log_path.open("ab") as log:
            proc = subprocess.Popen(command, cwd=BASE, env=env, stdin=subprocess.DEVNULL,
                                    stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        if proc.poll() is not None:
            raise RuntimeError(f"Local run exited immediately; inspect {log_path}")
    else:
        uid = os.getuid()
        runtime = f"/run/user/{uid}"
        base = ["/usr/bin/systemd-run", "--user", "--no-block", "--collect",
                f"--unit={unit}", "--property=Type=exec", "--property=WorkingDirectory=/srv/web3-hunter",
                f"--setenv=HOME=/home/hunter",
                f"--setenv=XDG_RUNTIME_DIR={runtime}", f"--setenv=DBUS_SESSION_BUS_ADDRESS=unix:path={runtime}/bus"]
        env = {"HOME": "/home/hunter", "PATH": "/usr/local/bin:/usr/bin:/bin",
               "XDG_RUNTIME_DIR": runtime, "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus"}
        result = subprocess.run([*base, *command], env=env, text=True, capture_output=True,
                                timeout=20, check=False)
        if result.returncode != 0:
            raise RuntimeError((result.stderr or result.stdout).strip()[:800])
    db.execute(
        "UPDATE targets SET state='scheduled',request_id=?,attempts=attempts+1,last_run_at=?,updated_at=? WHERE id=?",
        (request_id, utcnow(), utcnow(), target["id"]),
    )
    event(db, "target_launched", unit, target_id=int(target["id"]), request_id=request_id)
    db.commit()
    return request_id


def choose_target(db: sqlite3.Connection) -> sqlite3.Row | None:
    row = db.execute(
        """
        SELECT * FROM targets
        WHERE state='queued' AND deposit_required=0 AND public_source=1
          AND (next_eligible_at IS NULL OR next_eligible_at<=?)
        ORDER BY priority ASC, discovered_at ASC, id ASC LIMIT 1
        """,
        (utcnow(),),
    ).fetchone()
    if row is not None:
        return row
    days = int(config()["scheduler"].get("unchanged_reaudit_days", 0))
    if days <= 0:
        return None
    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).isoformat()
    row = db.execute(
        "SELECT * FROM targets WHERE state='completed' AND deposit_required=0 "
        "AND public_source=1 AND last_run_at IS NOT NULL AND last_run_at<=? "
        "ORDER BY last_run_at ASC,id ASC LIMIT 1",
        (cutoff,),
    ).fetchone()
    if row is not None:
        db.execute("UPDATE targets SET state='queued',reason='unchanged re-audit after cooldown',updated_at=? WHERE id=?",
                   (utcnow(), row["id"]))
        db.commit()
        return db.execute("SELECT * FROM targets WHERE id=?", (row["id"],)).fetchone()
    return None


def tick(db: sqlite3.Connection) -> str:
    reconcile(db)
    generate_snapshots(db)
    cfg = config()
    if not bool(cfg.get("enabled", True)):
        return "disabled"
    if paused(db):
        return "paused"
    free = disk_free_gb()
    warning = float(cfg["retention"].get("warn_below_gb", 8))
    if free < warning:
        warning_key = dt.datetime.now(dt.timezone.utc).strftime("disk-warning-%Y-%m-%d")
        seen = db.execute("SELECT 1 FROM settings WHERE key=?", (warning_key,)).fetchone()
        if not seen:
            notify(f"Hunt server disk warning\nFree: {free:.1f} GiB\nAutomatic cleanup keeps evidence and bundles.")
            db.execute("INSERT INTO settings(key,value,updated_at) VALUES(?,?,?)", (warning_key, "sent", utcnow()))
            db.commit()
    if free < float(cfg["retention"].get("pause_below_gb", 5)):
        notify(f"Hunt scheduler paused for low disk\nFree: {free:.1f} GiB\nRun cleanup before resuming.")
        return "low_disk"
    if lock_busy() or discovery_busy():
        return "active_hunt"
    target = choose_target(db)
    if target is None:
        # Unchanged re-audits are deliberately not automatic unless every newer lane is empty.
        return "empty_queue"
    skill_scout(db, target)
    request_id = launch_target(db, target)
    generate_snapshots(db)
    return f"launched {request_id} {target['program_name']}"


def safe_archive_member(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def package_run(db: sqlite3.Connection, request_id: str) -> Path:
    if not REQUEST_RE.fullmatch(request_id):
        raise SystemExit("invalid request id")
    audit = db.execute("SELECT * FROM audits WHERE request_id=?", (request_id,)).fetchone()
    if audit is None:
        import_history(db)
        audit = db.execute("SELECT * FROM audits WHERE request_id=?", (request_id,)).fetchone()
    if audit is None or not audit["run_dir"]:
        raise SystemExit("request has no run directory")
    run_dir = Path(str(audit["run_dir"])).resolve()
    runs_root = RUNS.resolve()
    if run_dir.parent != runs_root or not run_dir.is_dir():
        raise SystemExit("unsafe or missing run directory")
    full = bool(audit["has_lead"] or audit["has_poc"])
    bundle_dir = EXPORTS / "bundles"
    bundle_dir.mkdir(parents=True, exist_ok=True, mode=0o750)
    suffix = "full" if full else "review"
    destination = bundle_dir / f"{run_dir.name}-{request_id}-{suffix}.tar.gz"
    if destination.exists():
        return destination
    excludes = {"node_modules", "target", "out", "cache", "cache_forge", ".git", "gitdir-pristine"}
    include_roots = [run_dir / "manifest.json", run_dir / "artifacts", run_dir / "repo" / "audit-output", run_dir / "repo" / "audit-tests"]
    if full:
        include_roots.append(run_dir / "repo")
    with tarfile.open(destination, "w:gz", compresslevel=6) as archive:
        seen: set[Path] = set()
        for entry in include_roots:
            if not entry.exists():
                continue
            paths: Iterable[Path] = entry.rglob("*") if entry.is_dir() else [entry]
            for path in paths:
                if path in seen or path.is_symlink() or not path.is_file():
                    continue
                relative_parts = path.relative_to(run_dir).parts
                if any(part in excludes for part in relative_parts):
                    continue
                seen.add(path)
                archive.add(path, arcname=f"{run_dir.name}/{safe_archive_member(run_dir, path)}", recursive=False)
        receipt = {
            "schema_version": 1, "request_id": request_id, "created_at": utcnow(),
            "bundle_kind": suffix, "apple_silicon": True,
            "source_commit": audit["commit_hash"], "repository": audit["repository_url"],
            "server_verification_state": audit["state"], "skills": installed_skill_receipt(),
            "note": "No finding is confirmed until the local PoC executes and independent review accepts it.",
        }
        payload = json.dumps(receipt, indent=2, sort_keys=True).encode()
        info = tarfile.TarInfo(f"{run_dir.name}/BUNDLE-RECEIPT.json")
        info.size = len(payload)
        info.mtime = int(time.time())
        import io
        archive.addfile(info, io.BytesIO(payload))
    digest = hashlib.sha256(destination.read_bytes()).hexdigest()
    atomic_text(destination.with_suffix(destination.suffix + ".sha256"), f"{digest}  {destination.name}\n")
    db.execute("UPDATE audits SET bundle_path=? WHERE request_id=?", (str(destination), request_id))
    event(db, "bundle_created", str(destination), request_id=request_id)
    db.commit()
    return destination


def prune_rebuildable(run_dir: Path) -> int:
    root = run_dir.resolve()
    if root.parent != RUNS.resolve():
        return 0
    # The runner detaches each clone's .git directory after recording the source
    # URL and exact commit. Bundles deliberately exclude this directory, so it is
    # rebuildable and should not consume retention space once a run is terminal.
    names = {
        "node_modules",
        "target",
        "out",
        "cache",
        "cache_forge",
        "gitdir-pristine",
    }
    removed = 0
    for path in root.rglob("*"):
        if path.is_dir() and not path.is_symlink() and path.name in names:
            try:
                shutil.rmtree(path)
                removed += 1
            except OSError:
                pass
    return removed


def cleanup(db: sqlite3.Connection) -> dict[str, int]:
    cfg = config()["retention"]
    now = dt.datetime.now(dt.timezone.utc)
    counts = {"bundled": 0, "cache_dirs_removed": 0, "workspaces_removed": 0}
    for audit in db.execute("SELECT * FROM audits WHERE state NOT IN ('running','intake_running','scope_resolved') AND run_dir IS NOT NULL").fetchall():
        request_id = str(audit["request_id"])
        try:
            bundle = package_run(db, request_id)
            counts["bundled"] += int(bundle.is_file())
        except SystemExit:
            continue
        run_dir = Path(str(audit["run_dir"]))
        counts["cache_dirs_removed"] += prune_rebuildable(run_dir)
        updated = audit["updated_at"]
        try:
            age = (now - dt.datetime.fromisoformat(str(updated))).days
        except (TypeError, ValueError):
            age = 0
        keep = int(cfg["candidate_days"] if audit["has_lead"] or audit["has_poc"] else
                   cfg["failed_days"] if audit["state"] in {"failed", "verification_failed"} else cfg["rejected_days"])
        if age > keep and run_dir.resolve().parent == RUNS.resolve():
            shutil.rmtree(run_dir)
            counts["workspaces_removed"] += 1
    db.commit()
    generate_snapshots(db)
    return counts


def generate_snapshots(db: sqlite3.Connection) -> None:
    EXPORTS.mkdir(parents=True, exist_ok=True, mode=0o750)
    audits = db.execute("SELECT * FROM audits ORDER BY COALESCE(updated_at,started_at) DESC, request_id DESC").fetchall()
    history = [
        "# Audit history", "", f"Generated: {utcnow()}", "",
        "| Request | Program | Language | Commit | State | Gate | Lead | PoC | Bundle |",
        "|---|---|---|---|---|---|---:|---:|---|",
    ]
    for row in audits:
        bundle = Path(str(row["bundle_path"])).name if row["bundle_path"] else ""
        history.append(
            f"| `{row['request_id']}` | {str(row['program_name'] or '')[:60]} | {row['language'] or ''} | "
            f"`{str(row['commit_hash'] or '')[:12]}` | {row['state'] or ''} | {row['judge_gate'] or ''} | "
            f"{row['has_lead']} | {row['has_poc']} | {bundle} |"
        )
    atomic_text(EXPORTS / "AUDIT-HISTORY.md", "\n".join(history) + "\n")

    targets = db.execute(
        "SELECT * FROM targets WHERE state NOT IN ('completed','ineligible','disabled') ORDER BY priority,id"
    ).fetchall()
    queue = [
        "# Next targets", "", f"Generated: {utcnow()}", "",
        "| Priority | Program | Platform | Language | Kind | State | KYC | Reason | Scope |",
        "|---:|---|---|---|---|---|---|---|---|",
    ]
    for row in targets:
        queue.append(
            f"| {row['priority']} | {row['program_name']} | {row['platform']} | {row['language']} | "
            f"{row['target_kind']} | {row['state']} | {'yes' if row['kyc_required'] else 'no'} | "
            f"{str(row['reason'] or '')[:100]} | {row['scope_url']} |"
        )
    atomic_text(EXPORTS / "NEXT-TARGETS.md", "\n".join(queue) + "\n")
    atomic_json(EXPORTS / "skills-lock.snapshot.json", installed_skill_receipt())


def queue_text(db: sqlite3.Connection, telegram: bool = False) -> str:
    rows = db.execute(
        "SELECT id,program_name,language,target_kind,state,priority,request_id,reason FROM targets "
        "WHERE state NOT IN ('completed','ineligible','disabled') ORDER BY priority,id LIMIT 50"
    ).fetchall()
    lines = [f"Evergreen queue: {'paused' if paused(db) else 'running'}; {len(rows)} visible target(s)"]
    for row in rows:
        request = f" [{row['request_id']}]" if row["request_id"] else ""
        lines.append(f"- #{row['id']} P{row['priority']} {row['program_name']} ({row['language']}/{row['target_kind']}): {row['state']}{request}")
    pending = db.execute("SELECT count(*) AS n FROM skill_requests WHERE status='pending'").fetchone()["n"]
    lines.append(f"Pending skill approvals: {pending}; disk free: {disk_free_gb():.1f} GiB")
    value = "\n".join(lines)
    return value[:3900] if telegram else value


def history_text(db: sqlite3.Connection, telegram: bool = False) -> str:
    total = db.execute("SELECT count(*) AS n FROM audits").fetchone()["n"]
    unique_repos = db.execute("SELECT count(DISTINCT repository_url) AS n FROM audits WHERE repository_url IS NOT NULL").fetchone()["n"]
    states = db.execute("SELECT state,count(*) AS n FROM audits GROUP BY state ORDER BY n DESC").fetchall()
    lines = [f"Audit history: {total} runs across {unique_repos} repositories"]
    lines.extend(f"- {row['state']}: {row['n']}" for row in states)
    recent = db.execute("SELECT request_id,program_name,state,commit_hash FROM audits ORDER BY updated_at DESC LIMIT 10").fetchall()
    lines.append("Recent:")
    lines.extend(f"- {row['request_id']} {row['program_name']} {str(row['commit_hash'] or '')[:8]}: {row['state']}" for row in recent)
    value = "\n".join(lines)
    return value[:3900] if telegram else value


def downloadable_text(db: sqlite3.Connection, include_all: bool = False) -> str:
    states = TERMINAL_STATES if include_all else {"ready_for_human_review", "verification_failed"}
    placeholders = ",".join("?" for _ in states)
    rows = db.execute(
        f"SELECT * FROM audits WHERE run_dir IS NOT NULL AND state IN ({placeholders}) "
        "ORDER BY COALESCE(updated_at,started_at) DESC,request_id DESC",
        tuple(sorted(states)),
    ).fetchall()
    visible: list[tuple[sqlite3.Row, dict[str, Any]]] = []
    for row in rows:
        run_dir = Path(str(row["run_dir"] or ""))
        if run_dir.is_dir() and run_dir.resolve().parent == RUNS.resolve():
            request = load_json(REQUESTS / f"{row['request_id']}.json", {})
            visible.append((row, request if isinstance(request, dict) else {}))
    lines = [
        f"Downloadable audit results: {len(visible)}",
        "REQUEST       PROJECT / COMPONENT                         LANG      STATE                         GATE                        EVIDENCE  BUNDLE",
    ]
    for row, request in visible:
        project = str(request.get("program_name") or row["program_name"] or Path(str(row["run_dir"])).name)
        component = str(request.get("component") or "")
        label = f"{project} / {component}" if component else project
        evidence = "lead+poc" if row["has_lead"] and row["has_poc"] else (
            "poc" if row["has_poc"] else "lead" if row["has_lead"] else "review"
        )
        bundle = "ready" if row["bundle_path"] and Path(str(row["bundle_path"])).is_file() else "on-demand"
        lines.append(
            f"{row['request_id']:<13} {label[:43]:<43} {str(row['language'] or request.get('language') or '')[:9]:<9} "
            f"{str(row['state'] or '')[:29]:<29} {str(row['judge_gate'] or request.get('judge_gate') or '')[:27]:<27} "
            f"{evidence:<9} {bundle}"
        )
    lines.extend(["", "Download: hunt-sync get <request-id> [destination]",
                  "Include failed/quarantined runs: hunt-sync list --all"])
    return "\n".join(lines)


def target_for_request(db: sqlite3.Connection, request_id: str) -> sqlite3.Row | None:
    return db.execute(
        "SELECT t.* FROM targets t LEFT JOIN audits a ON a.target_id=t.id "
        "WHERE t.request_id=? OR a.request_id=? ORDER BY t.id LIMIT 1",
        (request_id, request_id),
    ).fetchone()


def approve_skill(db: sqlite3.Connection, token: str, approve: bool) -> str:
    row = db.execute("SELECT * FROM skill_requests WHERE token=? AND status='pending'", (token,)).fetchone()
    if row is None:
        raise SystemExit("skill request is missing or already decided")
    status = "rejected"
    if approve:
        status = "installed" if install_skill(str(row["package"])) else "install_failed"
    db.execute("UPDATE skill_requests SET status=?,decided_at=? WHERE token=?", (status, utcnow(), token))
    event(db, "skill_decision", f"{row['package']}: {status}", target_id=row["target_id"])
    db.commit()
    generate_snapshots(db)
    return f"{row['package']}: {status}"


def cmd_init(_: argparse.Namespace) -> None:
    with connect() as db:
        count = import_history(db)
        generate_snapshots(db)
    print(f"initialized {DB_PATH}; imported {count} request records")


def cmd_discover(_: argparse.Namespace) -> None:
    DISCOVERY_LOCK.parent.mkdir(parents=True, exist_ok=True)
    DISCOVERY_LOCK.touch(exist_ok=True)
    with DISCOVERY_LOCK.open("r+") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("discovery already running")
            return
        with connect() as db:
            print(f"discovered/updated {discover(db)} target records")


def cmd_tick(_: argparse.Namespace) -> None:
    with connect() as db:
        print(tick(db))


def cmd_reconcile(_: argparse.Namespace) -> None:
    with connect() as db:
        reconcile(db)
        generate_snapshots(db)
    print("reconciled")


def cmd_add(args: argparse.Namespace) -> None:
    with connect() as db:
        target_id = upsert_target(
            db, scope_url=args.scope_url, program_name=args.name or urllib.parse.urlsplit(args.scope_url).path.strip("/").split("/")[-1],
            language=args.language, target_kind=args.kind, kyc_required=args.kyc,
            deposit_required=False, public_source=True, source="operator",
        )
        db.commit()
        generate_snapshots(db)
    print(f"queued target #{target_id}")


def cmd_queue(args: argparse.Namespace) -> None:
    with connect() as db:
        reconcile(db)
        print(queue_text(db, telegram=args.telegram))


def cmd_history(args: argparse.Namespace) -> None:
    with connect() as db:
        import_history(db)
        generate_snapshots(db)
        print(history_text(db, telegram=args.telegram))


def cmd_downloadable(args: argparse.Namespace) -> None:
    with connect() as db:
        import_history(db)
        generate_snapshots(db)
        print(downloadable_text(db, include_all=args.all))


def cmd_pause(_: argparse.Namespace) -> None:
    with connect() as db:
        set_paused(db, True)
    print("evergreen scheduler paused; active hunt was not interrupted")


def cmd_resume(_: argparse.Namespace) -> None:
    with connect() as db:
        set_paused(db, False)
    print("evergreen scheduler resumed")


def cmd_skip(args: argparse.Namespace) -> None:
    with connect() as db:
        target = target_for_request(db, args.request_id)
        if target is None:
            raise SystemExit("request is not associated with an evergreen target")
        db.execute("UPDATE targets SET state='quarantined',reason='operator skipped',request_id=NULL,updated_at=? WHERE id=?", (utcnow(), target["id"]))
        event(db, "target_skipped", args.request_id, target_id=target["id"], request_id=args.request_id)
        db.commit()
        generate_snapshots(db)
    print(f"skipped {args.request_id}; scheduler will continue")


def cmd_disable(args: argparse.Namespace) -> None:
    with connect() as db:
        target = target_for_request(db, args.request_id)
        if target is None:
            raise SystemExit("request is not associated with an evergreen target")
        db.execute("UPDATE targets SET state='disabled',reason='operator disabled',request_id=NULL,updated_at=? WHERE id=?", (utcnow(), target["id"]))
        event(db, "target_disabled", args.request_id, target_id=target["id"], request_id=args.request_id)
        db.commit()
        generate_snapshots(db)
    print(f"disabled target for {args.request_id}")


def cmd_requeue(args: argparse.Namespace) -> None:
    with connect() as db:
        target = target_for_request(db, args.request_id)
        if target is None:
            raise SystemExit("request is not associated with an evergreen target")
        db.execute("UPDATE targets SET state='queued',reason=?,request_id=NULL,updated_at=? WHERE id=?", (args.guidance[:1000], utcnow(), target["id"]))
        event(db, "target_requeued", args.guidance, target_id=target["id"], request_id=args.request_id)
        db.commit()
        generate_snapshots(db)
    print(f"requeued target from {args.request_id} with guidance recorded")


def cmd_skill(args: argparse.Namespace) -> None:
    with connect() as db:
        print(approve_skill(db, args.token, args.action == "approve"))


def cmd_package(args: argparse.Namespace) -> None:
    with connect() as db:
        import_history(db)
        print(package_run(db, args.request_id))


def cmd_cleanup(_: argparse.Namespace) -> None:
    with connect() as db:
        import_history(db)
        print(json.dumps(cleanup(db), sort_keys=True))


def cmd_export(_: argparse.Namespace) -> None:
    with connect() as db:
        import_history(db)
        generate_snapshots(db)
    print(EXPORTS)


def cmd_digest(_: argparse.Namespace) -> None:
    with connect() as db:
        import_history(db)
        since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)).isoformat()
        rows = db.execute(
            "SELECT kind,count(*) AS n FROM events WHERE created_at>=? GROUP BY kind ORDER BY n DESC",
            (since,),
        ).fetchall()
        active = db.execute("SELECT count(*) AS n FROM targets WHERE state IN ('scheduled','running')").fetchone()["n"]
        queued = db.execute("SELECT count(*) AS n FROM targets WHERE state='queued'").fetchone()["n"]
        pending = db.execute("SELECT count(*) AS n FROM skill_requests WHERE status='pending'").fetchone()["n"]
        lines = ["Daily Web3 hunt digest", f"Active: {active}; queued: {queued}; skill approvals: {pending}",
                 f"Disk free: {disk_free_gb():.1f} GiB"]
        lines.extend(f"- {row['kind']}: {row['n']}" for row in rows[:12])
        if not rows:
            lines.append("- no scheduler events in the last 24 hours")
        message = "\n".join(lines)
        print(message)
        notify(message)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    sub = result.add_subparsers(dest="command", required=True)
    sub.add_parser("init").set_defaults(func=cmd_init)
    sub.add_parser("discover").set_defaults(func=cmd_discover)
    sub.add_parser("tick").set_defaults(func=cmd_tick)
    sub.add_parser("reconcile").set_defaults(func=cmd_reconcile)
    add = sub.add_parser("add")
    add.add_argument("scope_url"); add.add_argument("--name"); add.add_argument("--language", default="unknown")
    add.add_argument("--kind", default="unknown"); add.add_argument("--kyc", action="store_true"); add.set_defaults(func=cmd_add)
    queue = sub.add_parser("queue"); queue.add_argument("--telegram", action="store_true"); queue.set_defaults(func=cmd_queue)
    history = sub.add_parser("history"); history.add_argument("--telegram", action="store_true"); history.set_defaults(func=cmd_history)
    downloadable = sub.add_parser("downloadable"); downloadable.add_argument("--all", action="store_true"); downloadable.set_defaults(func=cmd_downloadable)
    sub.add_parser("pause").set_defaults(func=cmd_pause)
    sub.add_parser("resume").set_defaults(func=cmd_resume)
    skip = sub.add_parser("skip"); skip.add_argument("request_id"); skip.set_defaults(func=cmd_skip)
    disable = sub.add_parser("disable-target"); disable.add_argument("request_id"); disable.set_defaults(func=cmd_disable)
    retry = sub.add_parser("requeue"); retry.add_argument("request_id"); retry.add_argument("guidance"); retry.set_defaults(func=cmd_requeue)
    skill = sub.add_parser("skill"); skill.add_argument("action", choices=("approve", "reject")); skill.add_argument("token"); skill.set_defaults(func=cmd_skill)
    package = sub.add_parser("package"); package.add_argument("request_id"); package.set_defaults(func=cmd_package)
    sub.add_parser("cleanup").set_defaults(func=cmd_cleanup)
    sub.add_parser("export").set_defaults(func=cmd_export)
    sub.add_parser("digest").set_defaults(func=cmd_digest)
    return result


def main() -> None:
    args = parser().parse_args()
    args.func(args)


if __name__ == "__main__":
    main()

"""Admin-only Telegram commands for launching the supervised Web3 hunt pipeline."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time
from typing import Any
import urllib.parse


HUNTCTL = Path("/usr/local/bin/huntctl")
EVERGREEN = Path("/srv/web3-hunter/bin/hunt_evergreen.py")
SYSTEMD_RUN = Path("/usr/bin/systemd-run")
SYSTEMCTL = Path("/usr/bin/systemctl")
STATE_ROOT = Path(os.environ.get("HUNT_LAUNCHER_STATE_DIR", "/home/hunter/.hermes/hunt-launcher"))
PENDING_ROOT = STATE_ROOT / "pending"
GUIDANCE_ROOT = STATE_ROOT / "guidance"
STEERING_ROOT = STATE_ROOT / "steering"
LAUNCH_LOG = STATE_ROOT / "launches.jsonl"
REQUESTS_ROOT = Path(os.environ.get("HUNT_REQUESTS_DIR", "/srv/web3-hunter/requests"))
CONFIRM_TTL_SECONDS = 10 * 60
TOKEN_RE = re.compile(r"^[0-9a-f]{32}$")
REQUEST_ID_RE = re.compile(r"^[0-9a-f]{12}$")
MAX_GUIDANCE_CHARS = 2_000
MAX_GUIDED_RETRIES = 3
MAX_STEERING_MESSAGES = 10
RUNNING_STATES = frozenset({"intake_running", "scope_resolved", "running"})
# Steering reaches only the generator; later phases stay independent of the operator.
STEERABLE_PHASES = frozenset({
    "scope_intake",
    "waiting_for_hunt_lock",
    "repository_acquisition",
    "dependency_preparation",
    "repository_file_scope_mapping",
    "continuation_restore",
    "generator",
})
REPLYABLE_STATES = frozenset({"failed", "ready_for_human_review"})
DM_CHAT_TYPES = frozenset({"private", "dm", "direct"})
MONITOR_COMMANDS = frozenset({"status", "agents", "queue"})
SKILL_TOKEN_RE = re.compile(r"^[0-9a-f]{12}$")


class HuntLauncherError(ValueError):
    """An expected, user-facing launcher error."""


def _session_value(name: str) -> str:
    try:
        from gateway.session_context import get_session_env

        return str(get_session_env(name, "") or "").strip()
    except Exception:
        return str(os.environ.get(name, "") or "").strip()


def _identity() -> dict[str, str]:
    return {
        "platform": _session_value("HERMES_SESSION_PLATFORM").lower(),
        "chat_type": _session_value("HERMES_SESSION_CHAT_TYPE").lower(),
        "chat_id": _session_value("HERMES_SESSION_CHAT_ID"),
        "user_id": _session_value("HERMES_SESSION_USER_ID"),
    }


def _telegram_admin_ids() -> set[str]:
    raw = str(os.environ.get("TELEGRAM_ALLOWED_USERS", "") or "")
    return {
        item.strip()
        for item in raw.split(",")
        if item.strip() and re.fullmatch(r"[0-9]+", item.strip())
    }


def _require_admin_dm() -> dict[str, str]:
    identity = _identity()
    if identity["platform"] != "telegram" or identity["chat_type"] not in DM_CHAT_TYPES:
        raise HuntLauncherError("Hunt commands are available only in an authorized Telegram DM.")
    admins = _telegram_admin_ids()
    if not admins or identity["user_id"] not in admins:
        raise HuntLauncherError("This Telegram account is not authorized to start hunts.")
    if not identity["chat_id"]:
        raise HuntLauncherError("Telegram chat identity is unavailable; no hunt was started.")
    return identity


def _validate_scope_url(raw: str) -> str:
    value = raw.strip()
    if not value or len(value) > 2048:
        raise HuntLauncherError("Provide one HTTPS scope URL of at most 2048 characters.")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise HuntLauncherError("The scope URL must not contain whitespace or control characters.")
    try:
        parsed = urllib.parse.urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise HuntLauncherError(f"Invalid scope URL: {exc}") from exc
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise HuntLauncherError("The scope URL must use HTTPS and include a hostname.")
    if parsed.username or parsed.password:
        raise HuntLauncherError("The scope URL must not contain credentials.")
    if port not in (None, 443):
        raise HuntLauncherError("The scope URL must use the standard HTTPS port.")
    if parsed.fragment:
        raise HuntLauncherError("Remove the URL fragment after # and try again.")
    return value


def _ensure_state_root() -> None:
    PENDING_ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    GUIDANCE_ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    STEERING_ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        STATE_ROOT.chmod(0o700)
        PENDING_ROOT.chmod(0o700)
        GUIDANCE_ROOT.chmod(0o700)
        STEERING_ROOT.chmod(0o700)
    except OSError:
        pass


def _pending_path(token: str) -> Path:
    if not TOKEN_RE.fullmatch(token):
        raise HuntLauncherError("Invalid confirmation token.")
    return PENDING_ROOT / f"{token}.json"


def _cleanup_expired(now: float | None = None) -> None:
    _ensure_state_root()
    current = time.time() if now is None else now
    for path in PENDING_ROOT.glob("*.json"):
        try:
            payload = json.loads(path.read_text())
            if float(payload.get("expires_at", 0)) <= current:
                path.unlink(missing_ok=True)
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass


def _write_pending(payload: dict[str, Any]) -> str:
    _ensure_state_root()
    for _attempt in range(8):
        token = secrets.token_hex(16)
        path = _pending_path(token)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, separators=(",", ":"), sort_keys=True)
            handle.write("\n")
        return token
    raise HuntLauncherError("Could not allocate a confirmation token; no hunt was started.")


def _same_identity(payload: dict[str, Any], identity: dict[str, str]) -> bool:
    return (
        payload.get("platform") == identity["platform"]
        and payload.get("chat_id") == identity["chat_id"]
        and payload.get("user_id") == identity["user_id"]
    )


def _claim_pending(token: str, identity: dict[str, str]) -> tuple[dict[str, Any], Path, Path]:
    _cleanup_expired()
    pending = _pending_path(token)
    claimed = pending.with_suffix(".claimed")
    try:
        os.replace(pending, claimed)
    except FileNotFoundError as exc:
        raise HuntLauncherError("That request is missing, expired, or already used.") from exc
    try:
        payload = json.loads(claimed.read_text())
        if float(payload.get("expires_at", 0)) <= time.time():
            claimed.unlink(missing_ok=True)
            raise HuntLauncherError("That request expired; send /hunt again.")
        if not _same_identity(payload, identity):
            os.replace(claimed, pending)
            raise HuntLauncherError("That confirmation belongs to a different Telegram session.")
        return payload, pending, claimed
    except HuntLauncherError:
        raise
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        claimed.unlink(missing_ok=True)
        raise HuntLauncherError("The pending request is invalid; send /hunt again.") from exc


def _record_launch(payload: dict[str, Any], token: str, unit: str) -> None:
    _ensure_state_root()
    record = {
        "launched_at": int(time.time()),
        "mode": payload["mode"],
        "scope_url": payload["scope_url"],
        "run_target": payload.get("run_target") or payload["scope_url"],
        "telegram_user_id": payload["user_id"],
        "telegram_chat_id": payload["chat_id"],
        "unit": unit,
        "request_id": token[:12],
        "parent_request": payload.get("parent_request"),
        "root_request": payload.get("root_request") or token[:12],
        "has_guidance": bool(payload.get("guidance")),
        "confirmation_token_prefix": token[:8],
    }
    fd = os.open(LAUNCH_LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, separators=(",", ":"), sort_keys=True) + "\n")


def _launch_unit(payload: dict[str, Any], token: str) -> str:
    _ensure_state_root()
    if not HUNTCTL.is_file() or not os.access(HUNTCTL, os.X_OK):
        raise HuntLauncherError("huntctl is unavailable on the server.")
    if not SYSTEMD_RUN.is_file() or not os.access(SYSTEMD_RUN, os.X_OK):
        raise HuntLauncherError("systemd-run is unavailable on the server.")

    unit = f"web3-hunt-{token[:12]}"
    request_id = token[:12]
    uid = os.getuid()
    runtime_dir = str(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{uid}")
    bus_address = str(
        os.environ.get("DBUS_SESSION_BUS_ADDRESS") or f"unix:path={runtime_dir}/bus"
    )
    command = [
        str(SYSTEMD_RUN),
        "--user",
        "--no-block",
        "--collect",
        f"--unit={unit}",
        "--property=Type=exec",
        "--property=WorkingDirectory=/srv/web3-hunter",
        "--setenv=HOME=/home/hunter",
        "--setenv=HERMES_HOME=/home/hunter/.hermes",
        "--setenv=HERMES_DOCKER_BINARY=/usr/bin/podman",
        f"--setenv=XDG_RUNTIME_DIR={runtime_dir}",
        f"--setenv=DBUS_SESSION_BUS_ADDRESS={bus_address}",
        str(HUNTCTL),
        "run",
        "--request-id", request_id,
    ]
    parent_request = str(payload.get("parent_request") or "")
    if parent_request:
        if not REQUEST_ID_RE.fullmatch(parent_request):
            raise HuntLauncherError("The parent request id is invalid; no retry was started.")
        command.extend(["--parent-request", parent_request])
    guidance_path: Path | None = None
    guidance = str(payload.get("guidance") or "")
    if guidance:
        guidance_path = GUIDANCE_ROOT / f"{request_id}.txt"
        try:
            fd = os.open(guidance_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(guidance + "\n")
        except OSError as exc:
            raise HuntLauncherError(f"Could not save retry guidance: {exc}") from exc
        command.extend(["--guidance-file", str(guidance_path)])
    if payload["mode"] == "deep":
        command.append("--deep")
    command.append(str(payload.get("run_target") or payload["scope_url"]))

    run_env = {
        "HOME": "/home/hunter",
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "XDG_RUNTIME_DIR": runtime_dir,
        "DBUS_SESSION_BUS_ADDRESS": bus_address,
    }
    try:
        result = subprocess.run(
            command,
            env=run_env,
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        if guidance_path:
            guidance_path.unlink(missing_ok=True)
        raise HuntLauncherError(f"Could not queue the hunt: {exc}") from exc
    if result.returncode != 0:
        if guidance_path:
            guidance_path.unlink(missing_ok=True)
        detail = (result.stderr or result.stdout).strip().replace("\n", " ")[:400]
        raise HuntLauncherError(f"Could not queue the hunt: {detail or 'systemd-run failed'}")
    _record_launch(payload, token, unit)
    return unit


def _propose(raw_args: str, mode: str) -> str:
    try:
        identity = _require_admin_dm()
        parts = raw_args.strip().split()
        if len(parts) != 1:
            command = "/hunt_deep" if mode == "deep" else "/hunt"
            raise HuntLauncherError(f"Usage: {command} <official-https-scope-url>")
        scope_url = _validate_scope_url(parts[0])
        _cleanup_expired()
        now = int(time.time())
        token = _write_pending(
            {
                **identity,
                "mode": mode,
                "scope_url": scope_url,
                "created_at": now,
                "expires_at": now + CONFIRM_TTL_SECONDS,
            }
        )
        return (
            "Hunt request prepared; nothing has started yet.\n"
            f"Mode: {mode}\n"
            f"Scope: {scope_url}\n"
            "Expires: 10 minutes\n\n"
            f"Confirm: /hunt_confirm {token}\n"
            f"Cancel: /hunt_cancel {token}"
        )
    except HuntLauncherError as exc:
        return f"Hunt not started: {exc}"


def _confirm(raw_args: str) -> str:
    try:
        identity = _require_admin_dm()
        parts = raw_args.strip().split()
        if len(parts) != 1:
            raise HuntLauncherError("Usage: /hunt_confirm <token>")
        token = parts[0].lower()
        payload, pending, claimed = _claim_pending(token, identity)
        try:
            unit = _launch_unit(payload, token)
        except HuntLauncherError:
            if float(payload.get("expires_at", 0)) > time.time():
                os.replace(claimed, pending)
            else:
                claimed.unlink(missing_ok=True)
            raise
        claimed.unlink(missing_ok=True)
        return (
            "Hunt queued successfully.\n"
            f"Mode: {payload['mode']}\n"
            f"Scope: {payload['scope_url']}\n"
            f"Job: {unit}\n"
            "Telegram will send the started, stopped, or ready-for-review notification."
        )
    except HuntLauncherError as exc:
        return f"Hunt not started: {exc}"


def _cancel(raw_args: str) -> str:
    try:
        identity = _require_admin_dm()
        parts = raw_args.strip().split()
        if len(parts) != 1:
            raise HuntLauncherError("Usage: /hunt_cancel <token>")
        token = parts[0].lower()
        payload, _pending, claimed = _claim_pending(token, identity)
        claimed.unlink(missing_ok=True)
        return f"Cancelled {payload['mode']} hunt request for {payload['scope_url']}."
    except HuntLauncherError as exc:
        return f"Nothing cancelled: {exc}"


def _launch_records() -> list[dict[str, Any]]:
    try:
        lines = LAUNCH_LOG.read_text().splitlines()
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise HuntLauncherError(f"Could not read the hunt launch history: {exc}") from exc
    records: list[dict[str, Any]] = []
    for line in lines:
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            records.append(value)
    return records


def _request_state(request_id: str) -> dict[str, Any]:
    if not REQUEST_ID_RE.fullmatch(request_id):
        raise HuntLauncherError("Usage: /hunt_reply <12-character-request-id> <instruction>")
    path = REQUESTS_ROOT / f"{request_id}.json"
    try:
        value = json.loads(path.read_text())
    except FileNotFoundError as exc:
        raise HuntLauncherError("That request does not exist or predates guided replies.") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise HuntLauncherError(f"Could not read that request's state: {exc}") from exc
    if not isinstance(value, dict):
        raise HuntLauncherError("That request's state is invalid.")
    return value


def _trusted_request_manifest(state: dict[str, Any]) -> Path | None:
    """Return a request manifest only from hunter-controlled manifest locations."""
    raw = str(state.get("manifest") or "")
    if not raw:
        return None
    try:
        original = Path(raw)
        if original.is_symlink():
            return None
        candidate = original.resolve(strict=True)
        manifests = Path("/srv/web3-hunter/manifests").resolve(strict=True)
        runs = Path("/srv/web3-hunter/runs").resolve(strict=True)
        in_manifest_store = candidate.parent == manifests
        in_run = candidate.name == "manifest.json" and candidate.parent.parent == runs
    except (OSError, ValueError):
        return None
    if not (in_manifest_store or in_run) or not candidate.is_file():
        return None
    return candidate


def _owned_launch_record(request_id: str, state: dict[str, Any],
                         records: list[dict[str, Any]],
                         identity: dict[str, str]) -> dict[str, Any] | None:
    """Resolve Telegram ownership directly, through parents, or for one sole admin.

    SSH/systemd repairs do not pass through the Telegram launch ledger. A sole
    configured admin may adopt such a request, but only when its stored manifest is
    in a trusted hunter-controlled location. Multi-admin installations still require
    an explicit matching launch record.
    """
    current_id = request_id
    current_state = state
    visited: set[str] = set()
    for _depth in range(16):
        if current_id in visited:
            break
        visited.add(current_id)
        direct = next(
            (
                record for record in reversed(records)
                if record.get("request_id") == current_id
                and record.get("telegram_user_id") == identity["user_id"]
                and record.get("telegram_chat_id") == identity["chat_id"]
            ),
            None,
        )
        if direct is not None:
            owned = dict(direct)
            if current_id != request_id:
                owned["unit"] = ""
            manifest = _trusted_request_manifest(state)
            if manifest is not None:
                owned["run_target"] = str(manifest)
            owned["mode"] = str(state.get("mode") or owned.get("mode") or "balanced")
            return owned
        parent = str(current_state.get("parent_request") or "")
        if not REQUEST_ID_RE.fullmatch(parent):
            break
        try:
            current_state = _request_state(parent)
        except HuntLauncherError:
            break
        current_id = parent

    admins = _telegram_admin_ids()
    manifest = _trusted_request_manifest(state)
    if admins != {identity["user_id"]} or manifest is None:
        return None
    try:
        manifest_value = json.loads(manifest.read_text())
        scope_url = _validate_scope_url(
            str(manifest_value.get("authorization", {}).get("source_url") or "")
        )
    except (OSError, json.JSONDecodeError, AttributeError, HuntLauncherError):
        return None
    mode = str(state.get("mode") or "balanced")
    if mode not in {"balanced", "deep"}:
        return None
    return {
        "request_id": request_id,
        "telegram_user_id": identity["user_id"],
        "telegram_chat_id": identity["chat_id"],
        "mode": mode,
        "scope_url": scope_url,
        "run_target": str(manifest),
        "unit": "",
        "root_request": request_id,
        "has_guidance": False,
        "adopted_server_request": True,
    }


def _unit_active(unit: str) -> bool | None:
    """Return whether the hunt's transient unit is alive, or None when unknown."""
    if not re.fullmatch(r"web3-hunt-[0-9a-f]{12}", unit) or not SYSTEMCTL.is_file():
        return None
    uid = os.getuid()
    runtime_dir = str(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{uid}")
    env = {
        "HOME": "/home/hunter",
        "PATH": "/usr/bin:/bin",
        "XDG_RUNTIME_DIR": runtime_dir,
        "DBUS_SESSION_BUS_ADDRESS": str(
            os.environ.get("DBUS_SESSION_BUS_ADDRESS") or f"unix:path={runtime_dir}/bus"
        ),
    }
    try:
        result = subprocess.run(
            [str(SYSTEMCTL), "--user", "is-active", f"{unit}.service"],
            env=env, text=True, capture_output=True, timeout=10, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode == 0:
        return True
    return False if result.stdout.strip() in {"inactive", "failed"} else None


def _steer(request_id: str, state: dict[str, Any], guidance: str, identity: dict[str, str]) -> str:
    phase = str(state.get("phase") or "")
    if phase not in STEERABLE_PHASES:
        raise HuntLauncherError(
            f"Request {request_id} is past the generator ({phase or 'unknown phase'}). The judges run "
            "independently and cannot be steered; reply after the ready or failure message to follow up."
        )
    _ensure_state_root()
    inbox = STEERING_ROOT / request_id
    inbox.mkdir(mode=0o700, exist_ok=True)
    if inbox.is_symlink() or not inbox.is_dir():
        raise HuntLauncherError("The steering inbox is invalid; nothing was queued.")
    queued = len(list(inbox.glob("*.json")))
    delivered = int(state.get("steering_delivered") or 0)
    if queued + delivered >= MAX_STEERING_MESSAGES:
        raise HuntLauncherError(
            f"This hunt has reached the {MAX_STEERING_MESSAGES}-message steering limit."
        )
    name = f"{time.time_ns():020d}-{secrets.token_hex(4)}"
    staging = inbox / f"{name}.tmp"
    try:
        fd = os.open(staging, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(
                {
                    "text": guidance,
                    "received_at": int(time.time()),
                    "telegram_user_id": identity["user_id"],
                    "telegram_chat_id": identity["chat_id"],
                },
                handle,
                separators=(",", ":"),
                sort_keys=True,
            )
            handle.write("\n")
        os.replace(staging, inbox / f"{name}.json")
    except OSError as exc:
        staging.unlink(missing_ok=True)
        raise HuntLauncherError(f"Could not queue steering: {exc}") from exc
    when = "now" if phase == "generator" else "when the generator starts"
    return (
        "Steering queued.\n"
        f"Request: {request_id}\n"
        f"Message: {queued + delivered + 1}/{MAX_STEERING_MESSAGES}\n"
        f"It is delivered to the agent {when}; Telegram confirms delivery and relays the agent's acknowledgement.\n"
        "Steering may narrow or clarify the work but cannot expand permissions."
    )


def _validate_guidance(raw: str) -> str:
    guidance = raw.replace("\r\n", "\n").replace("\r", "\n").strip()
    if not guidance:
        raise HuntLauncherError("Tell the agent what to change on the guided retry.")
    if len(guidance) > MAX_GUIDANCE_CHARS:
        raise HuntLauncherError(f"Guidance must be at most {MAX_GUIDANCE_CHARS} characters.")
    if any(ord(char) < 32 and char not in {"\n", "\t"} for char in guidance):
        raise HuntLauncherError("Guidance contains unsupported control characters.")
    return guidance


def _reply(raw_args: str) -> str:
    try:
        identity = _require_admin_dm()
        parts = raw_args.strip().split(maxsplit=1)
        if len(parts) != 2:
            raise HuntLauncherError("Usage: /hunt_reply <request-id> <instruction>")
        request_id = parts[0].lower()
        guidance = _validate_guidance(parts[1])
        request_state = _request_state(request_id)

        records = _launch_records()
        original = _owned_launch_record(
            request_id, request_state, records, identity,
        )
        if original is None:
            raise HuntLauncherError("That request is not owned by this Telegram chat.")

        state = str(request_state.get("state", "unknown"))
        if state in RUNNING_STATES:
            if _unit_active(str(original.get("unit") or "")) is False:
                raise HuntLauncherError(
                    f"Request {request_id} stopped without recording a result (manual stop?). Inspect it over SSH."
                )
            return _steer(request_id, request_state, guidance, identity)
        if state not in REPLYABLE_STATES:
            raise HuntLauncherError(f"Request {request_id} is {state}; there is nothing to steer or retry.")

        root_request = str(original.get("root_request") or request_id)
        retry_count = sum(
            1 for record in records
            if record.get("root_request") == root_request and record.get("has_guidance") is True
        )
        if retry_count >= MAX_GUIDED_RETRIES:
            raise HuntLauncherError(
                f"This hunt has reached the {MAX_GUIDED_RETRIES}-retry safety limit. Review it over SSH before spending more."
            )

        payload = {
            **identity,
            "mode": str(original["mode"]),
            "scope_url": str(original["scope_url"]),
            "guidance": guidance,
            "parent_request": request_id,
            "root_request": root_request,
        }
        run_target = _trusted_request_manifest(request_state)
        if run_target is not None:
            payload["run_target"] = str(run_target)
        elif original.get("run_target"):
            payload["run_target"] = str(original["run_target"])
        token = secrets.token_hex(16)
        unit = _launch_unit(payload, token)
        if state == "ready_for_human_review":
            headline = "Follow-up queued successfully."
            detail = "It continues from the finished run's notes and PoCs, with fresh judges."
        else:
            headline = "Guided retry queued successfully."
            detail = "Finished generator or judge work is reused when possible; otherwise the hunt restarts."
        return (
            f"{headline}\n"
            f"Previous request: {request_id}\n"
            f"New request: {token[:12]}\n"
            f"Mode: {payload['mode']}\n"
            f"Job: {unit}\n"
            f"{detail}\n"
            "The instruction is audited and may narrow or clarify scope, but cannot expand permissions."
        )
    except HuntLauncherError as exc:
        return f"Reply not applied: {exc}"


def _monitor(command: str, raw_args: str) -> str:
    """Run one bounded, read-only monitoring command for an authorized admin."""
    try:
        _require_admin_dm()
        if command not in MONITOR_COMMANDS:
            raise HuntLauncherError("Unsupported monitoring command.")
        parts = raw_args.strip().split()
        if command == "queue":
            if parts:
                raise HuntLauncherError("Usage: /hunt_queue")
            argv = [str(HUNTCTL), "queue", "--telegram"]
        else:
            if len(parts) > 1 or (parts and not REQUEST_ID_RE.fullmatch(parts[0].lower())):
                raise HuntLauncherError(f"Usage: /hunt_{command} [12-character-request-id]")
            argv = [str(HUNTCTL), command]
            if parts:
                argv.append(parts[0].lower())
            argv.append("--telegram")
        result = subprocess.run(
            argv,
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
            env={
                "HOME": "/home/hunter",
                "HERMES_HOME": "/home/hunter/.hermes",
                "PATH": "/home/hunter/.local/bin:/usr/local/bin:/usr/sbin:/usr/bin:/bin",
                "XDG_RUNTIME_DIR": str(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"),
                "DBUS_SESSION_BUS_ADDRESS": str(
                    os.environ.get("DBUS_SESSION_BUS_ADDRESS")
                    or f"unix:path=/run/user/{os.getuid()}/bus"
                ),
            },
        )
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip().replace("\n", " ")[:500]
            raise HuntLauncherError(detail or "The monitor returned an error.")
        return result.stdout.strip()[:3900] or "No monitoring data is available."
    except subprocess.TimeoutExpired:
        return "Monitor unavailable: the read-only status command timed out."
    except OSError as exc:
        return f"Monitor unavailable: {exc}"
    except HuntLauncherError as exc:
        return f"Monitor unavailable: {exc}"


def _evergreen(command: str, raw_args: str) -> str:
    """Run one bounded scheduler command for the authorized Telegram admin."""
    try:
        _require_admin_dm()
        if not EVERGREEN.is_file():
            raise HuntLauncherError("The evergreen controller is not installed.")
        raw = raw_args.strip()
        argv = [str(EVERGREEN)]
        if command in {"history", "pause", "resume"}:
            if raw:
                raise HuntLauncherError(f"Usage: /hunt_{command}")
            argv.append(command)
            if command == "history":
                argv.append("--telegram")
        elif command == "add":
            parts = raw.split()
            if len(parts) != 1:
                raise HuntLauncherError("Usage: /hunt_add <official-scope-url>")
            argv.extend(["add", _validate_scope_url(parts[0])])
        elif command in {"skip", "disable-target", "package"}:
            parts = raw.lower().split()
            if len(parts) != 1 or not REQUEST_ID_RE.fullmatch(parts[0]):
                shown = command.replace("-", "_")
                raise HuntLauncherError(f"Usage: /hunt_{shown} <request-id>")
            argv.extend([command, parts[0]])
        elif command == "requeue":
            parts = raw.split(maxsplit=1)
            if len(parts) != 2 or not REQUEST_ID_RE.fullmatch(parts[0].lower()):
                raise HuntLauncherError("Usage: /hunt_retry <request-id> <instruction>")
            argv.extend(["requeue", parts[0].lower(), _validate_guidance(parts[1])])
        elif command in {"skill-approve", "skill-reject"}:
            token = raw.lower()
            if not SKILL_TOKEN_RE.fullmatch(token):
                shown = command.replace("-", "_")
                raise HuntLauncherError(f"Usage: /hunt_{shown} <approval-token>")
            argv.extend(["skill", "approve" if command.endswith("approve") else "reject", token])
        else:
            raise HuntLauncherError("Unsupported evergreen command.")
        result = subprocess.run(
            argv, text=True, capture_output=True, timeout=300, check=False,
            env={
                "HOME": "/home/hunter", "HERMES_HOME": "/home/hunter/.hermes",
                "PATH": "/home/hunter/.local/bin:/usr/local/bin:/usr/bin:/bin",
                "XDG_RUNTIME_DIR": str(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"),
                "DBUS_SESSION_BUS_ADDRESS": str(os.environ.get("DBUS_SESSION_BUS_ADDRESS") or f"unix:path=/run/user/{os.getuid()}/bus"),
            },
        )
        if result.returncode:
            detail = (result.stderr or result.stdout).strip().replace("\n", " ")[:700]
            raise HuntLauncherError(detail or "The scheduler returned an error.")
        return result.stdout.strip()[:3900] or "Done."
    except subprocess.TimeoutExpired:
        return "Scheduler command timed out; inspect /hunt_queue before retrying."
    except OSError as exc:
        return f"Scheduler unavailable: {exc}"
    except HuntLauncherError as exc:
        return f"Scheduler command not applied: {exc}"


def register(ctx) -> None:
    ctx.register_command(
        "hunt",
        handler=lambda raw_args: _propose(raw_args, "balanced"),
        description="Prepare a balanced Web3 source hunt from an official scope URL.",
    )
    ctx.register_command(
        "hunt-deep",
        handler=lambda raw_args: _propose(raw_args, "deep"),
        description="Prepare a deep Web3 source hunt from an official scope URL.",
    )
    ctx.register_command(
        "hunt-confirm",
        handler=_confirm,
        description="Confirm and queue a prepared Web3 hunt.",
    )
    ctx.register_command(
        "hunt-cancel",
        handler=_cancel,
        description="Cancel a prepared Web3 hunt.",
    )
    ctx.register_command(
        "hunt-reply",
        handler=_reply,
        description="Steer a running Web3 hunt, or retry/follow up a finished one.",
    )
    ctx.register_command(
        "hunt-status",
        handler=lambda raw_args: _monitor("status", raw_args),
        description="Show reconciled state for the latest or selected Web3 hunt.",
    )
    ctx.register_command(
        "hunt-agents",
        handler=lambda raw_args: _monitor("agents", raw_args),
        description="Show goals, evidence ledgers, and recent agent updates.",
    )
    ctx.register_command(
        "hunt-queue",
        handler=lambda raw_args: _monitor("queue", raw_args),
        description="Show active and queued Web3 hunt work.",
    )
    ctx.register_command(
        "hunt-history", handler=lambda raw_args: _evergreen("history", raw_args),
        description="Summarize imported and evergreen audit history.",
    )
    ctx.register_command(
        "hunt-add", handler=lambda raw_args: _evergreen("add", raw_args),
        description="Add an official bounty scope URL to the automatic queue.",
    )
    ctx.register_command(
        "hunt-pause", handler=lambda raw_args: _evergreen("pause", raw_args),
        description="Pause new automatic hunts without stopping the current one.",
    )
    ctx.register_command(
        "hunt-resume", handler=lambda raw_args: _evergreen("resume", raw_args),
        description="Resume automatic sequential hunts.",
    )
    ctx.register_command(
        "hunt-retry", handler=lambda raw_args: _evergreen("requeue", raw_args),
        description="Requeue a failed automatic hunt with operator guidance.",
    )
    ctx.register_command(
        "hunt-skip", handler=lambda raw_args: _evergreen("skip", raw_args),
        description="Keep a failed automatic target quarantined and move on.",
    )
    ctx.register_command(
        "hunt-disable-target", handler=lambda raw_args: _evergreen("disable-target", raw_args),
        description="Disable an automatic target until manually changed on the server.",
    )
    ctx.register_command(
        "hunt-skill-approve", handler=lambda raw_args: _evergreen("skill-approve", raw_args),
        description="Approve installation of an unknown-source optional audit skill.",
    )
    ctx.register_command(
        "hunt-skill-reject", handler=lambda raw_args: _evergreen("skill-reject", raw_args),
        description="Reject an optional audit skill recommendation.",
    )
    ctx.register_command(
        "hunt-package", handler=lambda raw_args: _evergreen("package", raw_args),
        description="Build or locate the local review bundle for one request.",
    )

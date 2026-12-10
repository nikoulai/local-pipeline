#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
DATA="${WEB3_HUNTER_ROOT:-$HOME/.local/share/web3-hunter}"
SKILLS="${HUNT_SKILLS_ROOT:-$HOME/.config/opencode/skills}"
CODEX_HOME="${CODEX_HOME:-$DATA/codex-home}"
OPENCODE_HOME="${OPENCODE_HOME:-$HOME/.config/opencode}"
mkdir -p "$DATA" "$DATA/tools/audit-findings-mcp" "$DATA/config" "$SKILLS"
mkdir -p "$CODEX_HOME"
cp "$ROOT/config/evergreen.json" "$DATA/config/evergreen.json"
cp -R "$ROOT/vendor/audit-findings-mcp/." "$DATA/tools/audit-findings-mcp/"
if [[ ! -e "$CODEX_HOME/auth.json" && -f "$HOME/.codex/auth.json" ]]; then
  ln -s "$HOME/.codex/auth.json" "$CODEX_HOME/auth.json"
fi
python3 - "$ROOT/config/codex-audit.toml.template" "$CODEX_HOME/config.toml" "$CODEX_HOME" "$OPENCODE_HOME" "$HOME/.ssh" <<'PY'
import pathlib, sys
template, target, codex_home, opencode_home, ssh_home = sys.argv[1:]
text = pathlib.Path(template).read_text().replace("@CODEX_HOME@", codex_home).replace("@OPENCODE_HOME@", opencode_home).replace("@SSH_HOME@", ssh_home)
pathlib.Path(target).write_text(text)
pathlib.Path(target).chmod(0o600)
PY
for skill in "$ROOT"/vendor/server-skills/*; do
  [[ -d "$skill" ]] || continue
  name="$(basename "$skill")"
  rm -rf "$SKILLS/$name"
  mkdir -p "$SKILLS/$name"
  (cd "$skill" && tar --exclude='.git' --exclude='__pycache__' -cf - .) | (cd "$SKILLS/$name" && tar -xf -)
done
python3 -m venv "$DATA/tools/audit-findings-mcp/.venv"
"$DATA/tools/audit-findings-mcp/.venv/bin/python" -m pip install --upgrade pip
"$DATA/tools/audit-findings-mcp/.venv/bin/python" -m pip install 'mcp==2.2.0'
chmod 700 "$DATA" "$DATA/tools/audit-findings-mcp/.venv" 2>/dev/null || true
python3 "$ROOT/bin/hunt_evergreen.py" init
cat <<EOF
Local workflow initialized at: $DATA

Next:
  1. The agent runner defaults to OpenCode (HUNT_AGENT_RUNNER=opencode).
     Install/configure Claude CLI and Codex CLI (still used for scope
     resolution and the independent Daybreak phase), and Podman; see README-MAC.md.
  2. Start Podman: podman machine init && podman machine start
  3. Run: ./local-hunt doctor
EOF

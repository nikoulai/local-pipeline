#!/usr/bin/env bash
# Deploy the local-pipeline upgrades to the web3-hunter server.
#
# Usage:
#   ./deploy-server.sh            # check connectivity + show what would change (dry run)
#   ./deploy-server.sh --apply    # back up remote files, rsync everything, run remote tests
#
# What it installs:
#   question/investigation     bin/hunt_questions.py + bin/question_program.py + bin/investigation_program.py -> $ROOT/bin/
#   goal framework upgrade      bin/hunt_goals.py + bin/goal_program.py -> $ROOT/bin/
#   claim promotion barrier     bin/claim_program.py + bin/submission_readiness.py -> $ROOT/bin/
#   replay evaluation mode      bin/hunt_replay.py     -> $ROOT/bin/
#   explicit model routing      bin/hunt_runners.py    -> $ROOT/bin/
#   planner/ledger integration  bin/huntctl.py         -> $ROOT/bin/
#   tests + replay fixtures     tests/                 -> $ROOT/tests/
#   docs                        QUESTION-FRAMEWORK.md, CLAIM-PROMOTION.md, README.md, VENDORED-SKILLS.md -> $ROOT/
#   pipeline skills (enabled)   vendored question/goal/workflow skills -> each runner skills root
#
set -euo pipefail

HOST="${DEPLOY_HOST:-root@2.29.195.117}"
ROOT="${DEPLOY_ROOT:-/opt/local-pipeline}"
# Runner skill roots to enable into. Operators can replace this whitespace-delimited list.
# Parse the scalar explicitly: quoting a default inside an array assignment turns all
# three roots into one pathname containing spaces.
SKILL_ROOTS_VALUE="${SKILL_ROOTS:-/root/.config/opencode/skills /root/.claude/skills /root/.codex/skills}"
read -r -a SKILL_ROOTS <<< "$SKILL_ROOTS_VALUE"
PIPELINE_SKILLS=(hunt hunt-questions hunt-goal hunt-workflow define-goal goal-prompt)
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
cd "$(dirname "$0")"

if ! ssh -o ConnectTimeout=8 -o BatchMode=yes "$HOST" true 2>/dev/null; then
  echo "ERROR: $HOST is unreachable (ssh check failed)." >&2
  exit 1
fi
echo "== connectivity: OK ($HOST)"

REMOTE_PLAN="$(ssh "$HOST" bash -s <<EOF
for f in bin/hunt_questions.py bin/question_program.py bin/investigation_program.py bin/hunt_goals.py bin/goal_program.py bin/claim_program.py bin/submission_readiness.py bin/hunt_replay.py bin/hunt_runners.py bin/hunt_review.py bin/huntctl.py tests/test_attack_agent_handoff.py tests/test_hunt_questions.py tests/test_investigation_program.py tests/test_goal_program.py tests/test_claim_program.py tests/test_submission_readiness.py tests/test_hunt_replay.py tests/test_hunt_runners.py QUESTION-FRAMEWORK.md CLAIM-PROMOTION.md META-QUESTION-REVIEW-PACKET.md local.env.example; do
  if [ -f $ROOT/\$f ]; then echo "update  \$f"; else echo "NEW     \$f"; fi
done
EOF
)"
echo "== planned changes:"; echo "$REMOTE_PLAN"
echo "== skill enable targets: ${SKILL_ROOTS[*]}"

if [ "${1:-}" != "--apply" ]; then
  echo "== dry run only; re-run with --apply to install"
  exit 0
fi

# 1. Remote backup of everything being overwritten (only paths that exist).
ssh "$HOST" bash -s "$ROOT" "$STAMP" <<'EOF'
set -e
ROOT="$1"; STAMP="$2"
BK="$ROOT/backups/upgrade-$STAMP"
mkdir -p "$BK"
cd "$ROOT"
for f in bin/hunt_questions.py bin/question_program.py bin/investigation_program.py bin/hunt_goals.py bin/goal_program.py bin/claim_program.py bin/submission_readiness.py bin/hunt_replay.py bin/hunt_runners.py bin/hunt_review.py bin/huntctl.py QUESTION-FRAMEWORK.md CLAIM-PROMOTION.md META-QUESTION-REVIEW-PACKET.md README.md local.env.example tests/test_attack_agent_handoff.py tests/test_hunt_questions.py tests/test_investigation_program.py tests/test_goal_program.py tests/test_claim_program.py tests/test_submission_readiness.py tests/test_hunt_replay.py tests/test_hunt_runners.py; do
  [ -f "$f" ] && cp -a --parents "$f" "$BK/" || true
done
for skill in hunt hunt-questions hunt-goal hunt-workflow define-goal goal-prompt; do
  [ -d "vendor/server-skills/$skill" ] && cp -a --parents "vendor/server-skills/$skill" "$BK/" || true
done
echo "backup: $BK"
EOF

# 2. Push binaries, tests, fixtures, docs.
rsync -avz \
  bin/hunt_questions.py bin/question_program.py bin/investigation_program.py bin/hunt_goals.py bin/goal_program.py bin/claim_program.py bin/submission_readiness.py bin/hunt_replay.py bin/hunt_runners.py bin/hunt_review.py bin/huntctl.py \
  "$HOST:$ROOT/bin/"
rsync -avz \
  tests/test_attack_agent_handoff.py tests/test_hunt_questions.py tests/test_investigation_program.py tests/test_goal_program.py tests/test_claim_program.py tests/test_submission_readiness.py tests/test_hunt_replay.py tests/test_hunt_runners.py \
  "$HOST:$ROOT/tests/"
rsync -avz \
  tests/replay-fixtures/ "$HOST:$ROOT/tests/replay-fixtures/"
rsync -avz \
  QUESTION-FRAMEWORK.md CLAIM-PROMOTION.md META-QUESTION-REVIEW-PACKET.md README.md VENDORED-SKILLS.md local.env.example deploy-server.sh \
  "$HOST:$ROOT/"

# 3. Ship every question/goal/workflow skill, then enable it in every runner root.
ssh "$HOST" "mkdir -p '$ROOT/vendor/server-skills'"
for skill in "${PIPELINE_SKILLS[@]}"; do
  rsync -avz "vendor/server-skills/$skill/" "$HOST:$ROOT/vendor/server-skills/$skill/"
done
for dest in "${SKILL_ROOTS[@]}"; do
  for skill in "${PIPELINE_SKILLS[@]}"; do
    ssh "$HOST" "mkdir -p '$dest' && rm -rf '$dest/$skill' && cp -a '$ROOT/vendor/server-skills/$skill' '$dest/$skill'"
  done
done

# 4. Verify on the server: compile + full test suite + fixture load.
ssh "$HOST" bash -s "$ROOT" <<'EOF'
set -e
cd "$1"
python3 -m py_compile bin/hunt_questions.py bin/question_program.py bin/investigation_program.py bin/hunt_goals.py bin/goal_program.py bin/claim_program.py bin/submission_readiness.py bin/hunt_replay.py bin/hunt_runners.py bin/hunt_review.py bin/huntctl.py
python3 -m unittest discover -s tests 2>&1 | tail -3
python3 - <<'PY'
import sys; sys.path.insert(0, 'bin')
from pathlib import Path
from hunt_replay import load_fixture
roots = sorted(p for p in Path('tests/replay-fixtures').iterdir() if p.is_dir())
print('fixtures on server:', ', '.join(load_fixture(p)['name'] for p in roots))
PY
EOF
echo "== deploy complete (backup: $ROOT/backups/upgrade-$STAMP)"
for dest in "${SKILL_ROOTS[@]}"; do
  for skill in "${PIPELINE_SKILLS[@]}"; do echo "== skill $skill enabled at $dest/$skill"; done
done

#!/usr/bin/env bash
# Install production-quality-harness skills into an agent's skills folder.
# Idempotent; never deletes user files. Copies skills/ from this repo.
set -euo pipefail

AGENT="auto"
TARGET="."

usage() {
  cat <<'EOF'
Usage: scripts/install.sh [--agent claude|codex|gemini|cursor|copilot|generic|auto]
                          [--target <dir>]

  --agent   Which agent to install for (default: auto-detect, fallback generic)
  --target  Project directory to install into (default: current directory)

Install locations (relative to --target):
  claude           .claude/skills
  codex, gemini    .agents/skills
  generic          .agents/skills
  cursor           .cursor/skills
  copilot          .github/skills
  auto             every existing agent folder found, else .agents/skills
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --agent)
      [ $# -ge 2 ] || { echo "error: --agent needs a value" >&2; exit 2; }
      AGENT="$2"; shift 2 ;;
    --target)
      [ $# -ge 2 ] || { echo "error: --target needs a value" >&2; exit 2; }
      TARGET="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_SKILLS="$SCRIPT_DIR/../skills"
[ -d "$SRC_SKILLS" ] || { echo "error: skills/ not found next to this script ($SRC_SKILLS)" >&2; exit 1; }
[ -d "$TARGET" ] || { echo "error: target directory does not exist: $TARGET" >&2; exit 1; }
TARGET="$(cd "$TARGET" && pwd)"

dest_for() {
  case "$1" in
    claude)  echo ".claude/skills" ;;
    codex|gemini|generic) echo ".agents/skills" ;;
    cursor)  echo ".cursor/skills" ;;
    copilot) echo ".github/skills" ;;
    *) return 1 ;;
  esac
}

install_into() {
  local rel="$1" dest="$TARGET/$1" skill name
  mkdir -p "$dest"
  for skill in "$SRC_SKILLS"/*/; do
    [ -f "$skill/SKILL.md" ] || continue
    name="$(basename "$skill")"
    mkdir -p "$dest/$name"
    cp -R "$skill/." "$dest/$name/"
    echo "installed: $name -> $rel/$name"
  done
}

case "$AGENT" in
  claude|codex|gemini|cursor|copilot|generic)
    install_into "$(dest_for "$AGENT")"
    ;;
  auto)
    found=0
    for pair in "claude:.claude" "codex:.agents" "cursor:.cursor" "copilot:.github"; do
      agent="${pair%%:*}"; dir="${pair##*:}"
      if [ -d "$TARGET/$dir" ]; then
        echo "detected: $dir (agent: $agent)"
        install_into "$(dest_for "$agent")"
        found=1
      fi
    done
    if [ "$found" -eq 0 ]; then
      echo "no existing agent folder detected; falling back to generic (.agents/skills)"
      install_into "$(dest_for generic)"
    fi
    ;;
  *)
    echo "error: unknown agent: $AGENT (expected claude|codex|gemini|cursor|copilot|generic|auto)" >&2
    exit 2
    ;;
esac

echo "done. Ask your agent to \"run the production gate\" before shipping."

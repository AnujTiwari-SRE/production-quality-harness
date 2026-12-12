#!/usr/bin/env bash
# Install production-quality-harness skills into an agent's skills folder.
# Idempotent; never deletes user files. Copies skills/ from this repo.
#
# Safety: refuses to install through symlinked destination components
# (a symlinked .claude/skills etc. could redirect writes outside the
# target project), and backs up any existing file that differs from
# the one being installed (<file>.bak) instead of silently overwriting.
set -euo pipefail

AGENT="auto"
TARGET="."
LITE=0

usage() {
  cat <<'EOF'
Usage: scripts/install.sh [--agent claude|codex|gemini|cursor|copilot|generic|auto]
                          [--target <dir>] [--lite]

  --agent   Which agent to install for (default: auto-detect, fallback generic)
  --target  Project directory to install into (default: current directory)
  --lite    Compact 2-skill bundle for smaller/faster models:
            production-gate (reused as-is from skills/) + condensed
            verify-five-angles (skills-lite/). Default: all 8 skills.

Install locations (relative to --target):
  claude           .claude/skills
  codex, gemini    .agents/skills
  generic          .agents/skills
  cursor           .cursor/skills
  copilot          .github/skills
  auto             every existing agent folder found, else .agents/skills
                   (copilot counts as found only if .github/skills or
                   .github/muse-instructions.md exists — a plain
                   .github folder is not a Copilot signal)

Refuses symlinked destination paths; differing existing files are
backed up to <file>.bak (with a warning) before being overwritten.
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
    --lite) LITE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
SRC_SKILLS="$SCRIPT_DIR/../skills"
[ -d "$SRC_SKILLS" ] || { echo "error: skills/ not found next to this script ($SRC_SKILLS)" >&2; exit 1; }
if [ "$LITE" -eq 1 ]; then
  [ -f "$SRC_SKILLS/production-gate/SKILL.md" ] || { echo "error: skills/production-gate not found" >&2; exit 1; }
  [ -f "$SCRIPT_DIR/../skills-lite/verify-five-angles/SKILL.md" ] || { echo "error: skills-lite/verify-five-angles not found" >&2; exit 1; }
fi
[ -d "$TARGET" ] || { echo "error: target directory does not exist: $TARGET" >&2; exit 1; }
# Physical path: the target root itself may be a symlink the user chose;
# everything *below* it is checked component by component.
TARGET="$(cd "$TARGET" && pwd -P)"

dest_for() {
  case "$1" in
    claude)  echo ".claude/skills" ;;
    codex|gemini|generic) echo ".agents/skills" ;;
    cursor)  echo ".cursor/skills" ;;
    copilot) echo ".github/skills" ;;
    *) return 1 ;;
  esac
}

# ensure_dir <relative-dir>: create $TARGET/<relative-dir> one component
# at a time, refusing if any existing component is a symlink or a
# non-directory, then verify the resolved path is still under $TARGET.
ensure_dir() {
  local rel="$1" path="$TARGET" part resolved
  local IFS='/'
  for part in $rel; do
    [ -n "$part" ] && [ "$part" != "." ] || continue
    path="$path/$part"
    if [ -L "$path" ]; then
      echo "error: refusing to install through symlinked path: $path" >&2
      echo "       (remove the symlink, or install with an explicit --target/--agent)" >&2
      exit 1
    fi
    if [ -e "$path" ] && [ ! -d "$path" ]; then
      echo "error: destination component exists and is not a directory: $path" >&2
      exit 1
    fi
    [ -d "$path" ] || mkdir "$path"
  done
  resolved="$(cd "$path" && pwd -P)"
  case "$resolved" in
    "$TARGET"|"$TARGET"/*) ;;
    *)
      echo "error: destination escapes target directory: $resolved (target: $TARGET)" >&2
      exit 1
      ;;
  esac
}

install_into() {
  local rel="$1" dest="$TARGET/$1" skill name src_file rel_file dst_file backup n
  ensure_dir "$rel"
  local skill_dirs=()
  if [ "$LITE" -eq 1 ]; then
    # Lite reuses production-gate as-is (no drift) + condensed verifier.
    skill_dirs=("$SRC_SKILLS/production-gate/" "$SCRIPT_DIR/../skills-lite/verify-five-angles/")
  else
    skill_dirs=("$SRC_SKILLS"/*/)
  fi
  for skill in "${skill_dirs[@]}"; do
    [ -f "$skill/SKILL.md" ] || continue
    name="$(basename "$skill")"
    if [ -n "$(find "$skill" -type l -print -quit)" ]; then
      echo "error: refusing to install skill containing symlinks: $skill" >&2
      exit 1
    fi
    ensure_dir "$rel/$name"
    # File by file (not cp -R) so hidden files are included and every
    # destination file can be checked before it is written.
    while IFS= read -r -d '' src_file; do
      rel_file="${src_file#"$skill"}"
      dst_file="$dest/$name/$rel_file"
      case "$rel_file" in
        */*) ensure_dir "$rel/$name/$(dirname "$rel_file")" ;;
      esac
      if [ -L "$dst_file" ]; then
        echo "error: refusing to overwrite symlinked file: $dst_file" >&2
        exit 1
      fi
      if [ -e "$dst_file" ] && ! cmp -s "$src_file" "$dst_file"; then
        backup="$dst_file.bak"
        n=1
        while [ -e "$backup" ] || [ -L "$backup" ]; do
          backup="$dst_file.bak.$n"
          n=$((n + 1))
        done
        echo "warning: overwriting differing file: $dst_file (backup: $backup)" >&2
        cp -p "$dst_file" "$backup"
      fi
      cp "$src_file" "$dst_file"
    done < <(find "$skill" -type f -print0)
    echo "installed: $name -> $rel/$name"
  done
}

case "$AGENT" in
  claude|codex|gemini|cursor|copilot|generic)
    install_into "$(dest_for "$AGENT")"
    ;;
  auto)
    found=0
    for pair in "claude:.claude" "codex:.agents" "cursor:.cursor"; do
      agent="${pair%%:*}"; dir="${pair##*:}"
      if [ -d "$TARGET/$dir" ]; then
        echo "detected: $dir (agent: $agent)"
        install_into "$(dest_for "$agent")"
        found=1
      fi
    done
    # Copilot: a plain .github folder (workflows, issue templates) is
    # not a Copilot signal. Only an existing skills folder or a Copilot
    # instructions file counts.
    if [ -d "$TARGET/.github/skills" ] || [ -f "$TARGET/.github/muse-instructions.md" ]; then
      echo "detected: .github/skills or .github/muse-instructions.md (agent: copilot)"
      install_into "$(dest_for copilot)"
      found=1
    fi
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

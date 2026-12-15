#!/usr/bin/env bash
set -euo pipefail

# Installer for pie-shell-guards (Claude Code shell-var-guard hooks + clvar + CLAUDE.md policy)
# Usage:
#   ./install.sh          # symlink hooks to this repo (default, keeps Claude Code synced with git)
#   ./install.sh --copy   # copy hook files instead of symlinking

MODE="symlink"
if [[ "${1:-}" == "--copy" ]]; then
  MODE="copy"
elif [[ -n "${1:-}" ]]; then
  echo "Usage: $0 [--copy]" >&2
  exit 1
fi

REPO_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CLAUDE_DIR="${CLAUDE_CONFIG_DIR:-$HOME/.claude}"
HOOKS_BASE="$CLAUDE_DIR/hooks"
TARGET_DIR="$HOOKS_BASE/shell-var-guard"
LOCAL_BIN="$HOME/.local/bin"
SETTINGS_FILE="$CLAUDE_DIR/settings.json"
CLAUDE_MD="$CLAUDE_DIR/CLAUDE.md"
POLICY_SRC="$REPO_DIR/CLAUDE.md"

mkdir -p "$HOOKS_BASE" "$LOCAL_BIN"

# 1. Install hooks directory (symlink or copy)
if [[ -L "$TARGET_DIR" ]]; then
  rm -f "$TARGET_DIR"
elif [[ -d "$TARGET_DIR" ]]; then
  BACKUP_DIR="${TARGET_DIR}.bak-$(date +%Y%m%d%H%M%S)"
  echo "Backing up existing $TARGET_DIR -> $BACKUP_DIR"
  mv "$TARGET_DIR" "$BACKUP_DIR"
fi

if [[ "$MODE" == "symlink" ]]; then
  ln -s "$REPO_DIR/hooks/shell-var-guard" "$TARGET_DIR"
else
  cp -a "$REPO_DIR/hooks/shell-var-guard" "$TARGET_DIR"
fi

chmod 0755 \
  "$TARGET_DIR/bin/clvar" \
  "$TARGET_DIR/hook_session_start.py" \
  "$TARGET_DIR/hook_pre_tool_use.py" \
  "$TARGET_DIR/hook_post_tool_use.py" \
  "$TARGET_DIR/hook_post_tool_use_failure.py"

# 2. Symlink clvar onto ~/.local/bin
ln -sfn "$TARGET_DIR/bin/clvar" "$LOCAL_BIN/clvar"

# 3. Merge hooks into ~/.claude/settings.json idempotently (with backup)
python3 - "$SETTINGS_FILE" "$TARGET_DIR" <<'PY'
import json
import shutil
import sys
import time
from pathlib import Path

settings_path = Path(sys.argv[1])
target_dir = Path(sys.argv[2])

if settings_path.exists():
    raw = settings_path.read_text(encoding="utf-8")
    data = json.loads(raw) if raw.strip() else {}
    backup = settings_path.with_name(f"settings.json.pre-pie-shell-guards-{int(time.time())}.bak")
    shutil.copy2(settings_path, backup)
else:
    data = {}

hooks = data.setdefault("hooks", {})

desired = [
    ("SessionStart", None, f"python3 {target_dir / 'hook_session_start.py'}"),
    ("PreToolUse", "Bash", f"python3 {target_dir / 'hook_pre_tool_use.py'}"),
    ("PostToolUse", "Bash", f"python3 {target_dir / 'hook_post_tool_use.py'}"),
    ("PostToolUseFailure", "Bash", f"python3 {target_dir / 'hook_post_tool_use_failure.py'}"),
]

def already_present(entries, cmd):
    for entry in entries:
        for h in entry.get("hooks", []):
            if h.get("command") == cmd:
                return True
    return False

for event, matcher, cmd in desired:
    entries = hooks.setdefault(event, [])
    if already_present(entries, cmd):
        continue
    hook_obj = {"type": "command", "command": cmd}
    if matcher is None:
        # Append to existing unmatched entry if one exists, else create one
        placed = False
        for entry in entries:
            if "matcher" not in entry or entry["matcher"] in (None, ""):
                entry.setdefault("hooks", []).append(hook_obj)
                placed = True
                break
        if not placed:
            entries.append({"hooks": [hook_obj]})
    else:
        placed = False
        for entry in entries:
            if entry.get("matcher") == matcher:
                entry.setdefault("hooks", []).append(hook_obj)
                placed = True
                break
        if not placed:
            entries.append({"matcher": matcher, "hooks": [hook_obj]})

settings_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
PY

# 4. Install/update marked policy block in ~/.claude/CLAUDE.md idempotently
python3 - "$CLAUDE_MD" "$POLICY_SRC" <<'PY'
import re
import shutil
import sys
import time
from pathlib import Path

claude_md = Path(sys.argv[1])
policy_src = Path(sys.argv[2])

BEGIN = "<!-- >>> pie-shell-guards >>> -->"
END = "<!-- <<< pie-shell-guards <<< -->"

policy_text = policy_src.read_text(encoding="utf-8").strip()
block = f"{BEGIN}\n{policy_text}\n{END}\n"

if claude_md.exists():
    existing = claude_md.read_text(encoding="utf-8")
    backup = claude_md.with_name(f"CLAUDE.md.pre-pie-shell-guards-{int(time.time())}.bak")
    shutil.copy2(claude_md, backup)
else:
    existing = ""

marked_re = re.compile(re.escape(BEGIN) + r".*?" + re.escape(END) + r"\n?", re.DOTALL)
legacy_re = re.compile(r"\n?# Shell Variable & Expansion Safety Policy\b.*\Z", re.DOTALL)

if marked_re.search(existing):
    updated = marked_re.sub(lambda _: block, existing)
elif legacy_re.search(existing):
    updated = legacy_re.sub(lambda _: "\n\n" + block, existing)
else:
    sep = "\n\n" if existing.strip() else ""
    updated = existing.rstrip() + sep + block

claude_md.write_text(updated, encoding="utf-8")
PY

echo "Installed pie-shell-guards ($MODE mode):"
echo "  hooks:    $TARGET_DIR"
echo "  cli:      $LOCAL_BIN/clvar"
echo "  settings: $SETTINGS_FILE"
echo "  policy:   $CLAUDE_MD"
echo "Start or resume a Claude Code session for SessionStart to activate clvar env sourcing."

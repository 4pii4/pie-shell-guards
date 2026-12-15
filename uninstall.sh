#!/usr/bin/env bash
set -euo pipefail

# Uninstaller for pie-shell-guards

CLAUDE_DIR="${CLAUDE_CONFIG_DIR:-$HOME/.claude}"
TARGET_DIR="$CLAUDE_DIR/hooks/shell-var-guard"
LOCAL_BIN="$HOME/.local/bin"
SETTINGS_FILE="$CLAUDE_DIR/settings.json"
CLAUDE_MD="$CLAUDE_DIR/CLAUDE.md"

# 1. Remove our hooks from settings.json (preserving all other hooks & settings)
if [[ -f "$SETTINGS_FILE" ]]; then
  python3 - "$SETTINGS_FILE" <<'PY'
import json
import shutil
import sys
import time
from pathlib import Path

settings_path = Path(sys.argv[1])
raw = settings_path.read_text(encoding="utf-8")
if not raw.strip():
    sys.exit(0)
data = json.loads(raw)
backup = settings_path.with_name(f"settings.json.pre-uninstall-pie-shell-guards-{int(time.time())}.bak")
shutil.copy2(settings_path, backup)

hooks = data.get("hooks", {})
markers = (
    "shell-var-guard/hook_session_start.py",
    "shell-var-guard/hook_pre_tool_use.py",
    "shell-var-guard/hook_post_tool_use.py",
    "shell-var-guard/hook_post_tool_use_failure.py",
)

for event in list(hooks.keys()):
    new_entries = []
    for entry in hooks[event]:
        kept_hooks = [
            h for h in entry.get("hooks", [])
            if not any(m in str(h.get("command", "")) for m in markers)
        ]
        if kept_hooks:
            entry["hooks"] = kept_hooks
            new_entries.append(entry)
    if new_entries:
        hooks[event] = new_entries
    else:
        del hooks[event]

settings_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
PY
fi

# 2. Remove marked block from CLAUDE.md
if [[ -f "$CLAUDE_MD" ]]; then
  python3 - "$CLAUDE_MD" <<'PY'
import re
import sys
from pathlib import Path

claude_md = Path(sys.argv[1])
BEGIN = "<!-- >>> pie-shell-guards >>> -->"
END = "<!-- <<< pie-shell-guards <<< -->"
existing = claude_md.read_text(encoding="utf-8")
marked_re = re.compile(r"\n*" + re.escape(BEGIN) + r".*?" + re.escape(END) + r"\n*", re.DOTALL)
updated = marked_re.sub("\n", existing).strip()
claude_md.write_text((updated + "\n") if updated else "", encoding="utf-8")
PY
fi

# 3. Remove clvar symlink and hook target
if [[ -L "$LOCAL_BIN/clvar" ]]; then
  rm -f "$LOCAL_BIN/clvar"
fi
if [[ -L "$TARGET_DIR" ]]; then
  rm -f "$TARGET_DIR"
elif [[ -d "$TARGET_DIR" ]]; then
  rm -rf "$TARGET_DIR"
fi

echo "Uninstalled pie-shell-guards from $CLAUDE_DIR"

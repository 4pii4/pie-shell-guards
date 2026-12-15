#!/usr/bin/env python3
"""Claude Code SessionStart hook for shell-var-guard.

Initializes per-session variable store and writes an idempotent loader block
to $CLAUDE_ENV_FILE so `clvar` is on PATH and `vars.env` is sourced before
every Bash tool call in the session.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shlex
import sys

GUARD_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(GUARD_ROOT))

import state_store  # noqa: E402

BEGIN_MARKER = "# >>> claude-shell-var-guard >>>"
END_MARKER = "# <<< claude-shell-var-guard <<<"


def build_env_block(session_id: str, state_dir: Path, vars_env: Path, bin_dir: Path) -> str:
    sid = state_store.sanitize_session_id(session_id)
    lines = [
        BEGIN_MARKER,
        f"export CLAUDE_VAR_GUARD_SESSION={shlex.quote(sid)}",
        f"export CLAUDE_VAR_GUARD_STATE_DIR={shlex.quote(str(state_dir))}",
        f"export CLAUDE_VAR_GUARD_ENV={shlex.quote(str(vars_env))}",
        f'case ":${{PATH:-}}:" in',
        f'  *":{bin_dir}:"*) ;;',
        f'  *) export PATH={shlex.quote(str(bin_dir))}:"${{PATH:-}}" ;;',
        "esac",
        'if [ -r "$CLAUDE_VAR_GUARD_ENV" ]; then',
        '  . "$CLAUDE_VAR_GUARD_ENV"',
        "fi",
        END_MARKER,
        "",
    ]
    return "\n".join(lines)


def update_claude_env_file(env_file: Path, block: str) -> None:
    env_file.parent.mkdir(parents=True, exist_ok=True)
    existing = ""
    if env_file.exists():
        try:
            existing = env_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            existing = ""

    pattern = re.compile(
        re.escape(BEGIN_MARKER) + r".*?" + re.escape(END_MARKER) + r"\n?",
        re.DOTALL,
    )
    if pattern.search(existing):
        updated = pattern.sub(lambda _: block, existing)
    else:
        sep = "\n" if existing and not existing.endswith("\n") else ""
        updated = existing + sep + block

    env_file.write_text(updated, encoding="utf-8")


def main() -> int:
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        payload = {}

    session_id = str(payload.get("session_id") or "default")
    source = str(payload.get("source") or "")
    reset = source == "clear"

    vars_env = state_store.init_session(session_id, reset=reset)
    state_dir = vars_env.parent
    bin_dir = GUARD_ROOT / "bin"

    env_file_str = os.environ.get("CLAUDE_ENV_FILE", "").strip()
    if env_file_str:
        block = build_env_block(session_id, state_dir, vars_env, bin_dir)
        update_claude_env_file(Path(env_file_str), block)

    state_store.cleanup_stale_sessions(max_age_days=14)
    return 0


if __name__ == "__main__":
    sys.exit(main())

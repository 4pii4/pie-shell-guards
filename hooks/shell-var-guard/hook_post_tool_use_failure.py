#!/usr/bin/env python3
"""Claude Code PostToolUseFailure (Bash) hook for shell-var-guard.

Clears any pending verification receipt whenever a Bash tool call fails, so
a failed verification can never leave stale state behind.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys

GUARD_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(GUARD_ROOT))

import state_store  # noqa: E402


def main() -> int:
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        return 0

    if payload.get("tool_name") != "Bash":
        return 0

    session_id = str(payload.get("session_id") or "default")
    state_store.clear_pending_verify(session_id)
    return 0


if __name__ == "__main__":
    sys.exit(main())

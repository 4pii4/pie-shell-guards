#!/usr/bin/env python3
"""Claude Code PostToolUse (Bash) hook for shell-var-guard.

Promotes pending `clvar verify` receipts into `state.json["verified"]` ONLY
when the `clvar verify` Bash tool call actually succeeded.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any, List, Optional

GUARD_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(GUARD_ROOT))

import hook_pre_tool_use  # noqa: E402
import shell_analyzer  # noqa: E402
import state_store  # noqa: E402


def _response_succeeded(tool_response: Any) -> bool:
    if tool_response is None:
        return True
    if isinstance(tool_response, dict):
        if tool_response.get("interrupted") is True:
            return False
        if tool_response.get("is_error") is True or tool_response.get("isError") is True:
            return False
        for key in ("exitCode", "exit_code"):
            if key in tool_response and tool_response[key] not in (0, None):
                return False
    return True


def _extract_verified_names_from_command(command: str) -> Optional[List[str]]:
    res = shell_analyzer.analyze(command)
    if res.parse_error or res.has_pipeline or res.has_compound or res.has_or_list or res.has_background:
        return None
    if res.var_refs or res.findings:
        return None

    action_cmds = []
    for st in res.statements:
        if len(st.commands) != 1:
            return None
        sc = st.commands[0]
        is_set, _, err = shell_analyzer.parse_set_strict_options(sc)
        if is_set and not err:
            continue
        action_cmds.append(sc)

    if len(action_cmds) != 1:
        return None
    sc = action_cmds[0]
    if not shell_analyzer.is_clvar_command(sc) or sc.redirects:
        return None
    if len(sc.words) < 2 or not (sc.words[1].is_fully_literal and sc.words[1].literal_value == "verify"):
        return None

    names, err = hook_pre_tool_use._extract_clvar_verify_names(sc.words)
    if err or not names:
        return None
    return names


def main() -> int:
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        return 0

    if payload.get("tool_name") != "Bash":
        return 0

    session_id = str(payload.get("session_id") or "default")
    tool_use_id = str(payload.get("tool_use_id") or "")
    tool_input = payload.get("tool_input") or {}
    tool_response = payload.get("tool_response")
    command = str(tool_input.get("command") or "") if isinstance(tool_input, dict) else ""

    if not _response_succeeded(tool_response):
        state_store.clear_pending_verify(session_id)
        return 0

    expected_names = _extract_verified_names_from_command(command)
    if expected_names:
        state_store.promote_pending_verify(session_id, expected_names, tool_use_id=tool_use_id)
    else:
        state_store.clear_pending_verify(session_id)

    return 0


if __name__ == "__main__":
    sys.exit(main())

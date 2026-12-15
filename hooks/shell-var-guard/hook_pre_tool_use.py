#!/usr/bin/env python3
"""Claude Code PreToolUse (Bash) hook for shell-var-guard.

Enforces that any shell command involving variables, assignments, command
substitutions ($(), backticks), or shell expansions follows the strict 3-step
workflow across separate Bash tool calls with strict failsafes and simple
inspectable statements:
  1. Set:    clvar set / clvar set-cmd / clvar set-glob
  2. Verify: clvar verify NAME
  3. Use:    set -euo pipefail + single simple statement using "${NAME:?...}"
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import List, Optional, Tuple

GUARD_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(GUARD_ROOT))

import shell_analyzer  # noqa: E402
from shell_analyzer import AnalysisResult, SimpleCommand, Statement, Token, VarReference  # noqa: E402
import state_store  # noqa: E402


MAX_PURE_GUARDS = 3

WORKFLOW_GUIDE = (
    "Required 3-step workflow (separate sequential Bash tool calls — never combine steps):\n"
    "  Step 1 (Set):    clvar set VAR 'literal'   OR   clvar set-cmd [--single-line] VAR -- <simple read-only cmd>\n"
    "                   OR   clvar set-glob [--single] VAR -- '<quoted glob pattern>'\n"
    "  Step 2 (Verify): clvar verify VAR   (or 'clvar verify --redact VAR' for secrets)\n"
    "  Step 3 (Use):    set -euo pipefail\n"
    '                   <single simple command using "${VAR:?VAR is unset or empty}">\n'
    "Alternative (when no variable is needed): run a plain read-only command with no shell variables/expansions to inspect values, then run the target command with explicit literal arguments."
)


def emit_deny(reason: str) -> None:
    payload = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }
    sys.stdout.write(json.dumps(payload))
    sys.stdout.flush()


def _extract_clvar_verify_names(words: List[Token]) -> Tuple[Optional[List[str]], Optional[str]]:
    """Parse `clvar verify [flags] NAME...` tokens and return (names, error_msg)."""
    if len(words) < 2:
        return None, "clvar verify requires at least one variable name"
    args: List[str] = []
    for tok in words[2:]:
        if not tok.is_fully_literal or tok.literal_value is None:
            return None, "clvar verify arguments must be plain literal names/flags (no shell expansions)"
        args.append(tok.literal_value)

    i = 0
    while i < len(args):
        a = args[i]
        if a in (
            "--redact", "--allow-empty", "--single-line",
            "--path-exists", "--file-exists", "--dir-exists", "--not-root",
        ):
            i += 1
        elif a in ("--expect", "--regex"):
            if i + 1 >= len(args):
                return None, f"clvar verify option '{a}' requires an argument"
            i += 2
        elif a == "--":
            i += 1
            break
        elif a.startswith("-"):
            return None, f"unknown option '{a}' for clvar verify"
        else:
            break

    names = args[i:]
    if not names:
        return None, "clvar verify requires at least one variable name"
    for name in names:
        if not shell_analyzer.is_valid_var_name(name):
            return None, f"invalid variable name {name!r} in clvar verify"
    return names, None


def _validate_var_refs(
    var_refs: List[VarReference],
    session_id: str,
    state: dict,
) -> List[str]:
    violations: List[str] = []
    seen_unverified: set[str] = set()
    for vr in var_refs:
        if not vr.quoted:
            violations.append(
                f"unquoted variable expansion {vr.raw} — wrap in double quotes with strict failsafe: \"${{{vr.name}:?{vr.name} is unset or empty}}\""
            )
        if vr.has_nested_expansion_in_msg:
            violations.append(
                f"nested shell expansion inside parameter error message {vr.raw} is forbidden"
            )
        if not shell_analyzer.is_valid_var_name(vr.name):
            violations.append(
                f"special/positional shell parameter {vr.raw} is disallowed; bind a named variable with clvar set/set-cmd, verify it, and use \"${{NAME:?...}}\""
            )
            continue

        is_ok, allow_empty, why = state_store.is_var_currently_verified(session_id, vr.name, state=state)
        if not is_ok:
            if vr.name not in seen_unverified:
                seen_unverified.add(vr.name)
                violations.append(why)

        if vr.kind == "strict_nonempty":
            pass
        elif vr.kind == "strict_unset":
            if not allow_empty:
                violations.append(
                    f"parameter expansion {vr.raw} uses '?' (allows empty); use strict non-empty failsafe \"${{{vr.name}:?{vr.name} is unset or empty}}\" (or verify with --allow-empty if empty is genuinely intended)"
                )
        elif vr.kind == "bare":
            violations.append(
                f"bare variable expansion {vr.raw} lacks strict failsafe — use \"${{{vr.name}:?{vr.name} is unset or empty}}\""
            )
        else:
            violations.append(
                f"unsafe/transforming parameter expansion {vr.raw} is disallowed — use strict \"${{{vr.name}:?{vr.name} is unset or empty}}\" (compute any derived value into a new variable in Step 1, verify in Step 2, then use)"
            )
    return violations


def _check_disallowed_findings(res: AnalysisResult) -> List[str]:
    violations: List[str] = []
    seen: set[Tuple[str, str]] = set()
    labels = {
        "cmd_subst": "inline command substitution $(...) is disallowed; capture into a variable with 'clvar set-cmd' (Step 1) or inspect with a plain variable-free read-only command first",
        "backtick": "backtick command substitution `...` is disallowed; capture into a variable with 'clvar set-cmd' (Step 1) or inspect first",
        "proc_subst": "process substitution <(...)/ >(...)/ =(...) is disallowed; decompose into separate inspectable steps",
        "arith_exp": "inline arithmetic expansion $((...))/$[...] is disallowed; compute and verify the value in separate steps",
        "arith_cmd": "arithmetic command ((...)) mutates/evaluates shell variables inline; compute and verify in separate steps",
        "glob": "unquoted shell glob expansion (*, ?, [...]) is disallowed; either quote patterns for tools (e.g. find -name '*.jar') or capture via 'clvar set-glob VAR -- \"pattern\"' (Step 1) -> 'clvar verify VAR' (Step 2)",
        "brace": "unquoted brace expansion ({a,b}, {1..N}) is disallowed; use explicit literals or separate inspectable steps",
        "tilde": "unquoted tilde expansion (~) is disallowed; use an explicit literal path (e.g. /absolute/path/...) or verify HOME first and use \"${HOME:?HOME is unset}\"",
        "heredoc_exp": "shell expansion inside an unquoted heredoc (<<EOF) is disallowed; use a quoted literal heredoc (<<'EOF') or write files with the Write tool",
        "nested_shell": "nested shell execution (sh/bash/zsh -c, eval, or piping into a shell) containing variables/expansions is disallowed; run simple inspectable top-level commands instead",
        "assignment": "raw shell variable assignment does not persist across separate Bash tool calls and cannot be verified before use; use 'clvar set' / 'clvar set-cmd' in Step 1",
        "var_builtin": "raw shell variable builtins (export/declare/local/read/unset/let/set --) are disallowed; use 'clvar set' / 'clvar unset' instead",
        "source_builtin": "sourcing shell scripts ('source'/'.') evaluates uninspected variables in-process and does not persist across Bash tool calls",
    }
    for f in res.findings:
        key = (f.kind, f.detail)
        if key in seen:
            continue
        seen.add(key)
        base_msg = labels.get(f.kind, f"disallowed shell expansion ({f.kind})")
        violations.append(f"{base_msg} [found: {f.detail or f.raw}]")
    return violations


def _check_strict_preamble_and_structure(
    res: AnalysisResult,
    require_preamble: bool,
) -> Tuple[List[str], Optional[SimpleCommand]]:
    """Validate strict failsafe preamble, optional pure guards, and single simple action statement.

    Returns (violations, action_simple_command_or_None).
    """
    violations: List[str] = []

    if res.has_pipeline:
        violations.append("pipelines ('|') are disallowed in variable-bearing commands; use simple single statements or inspect first with a variable-free read-only command")
    if res.has_compound:
        violations.append("compound shell constructs (if/for/while/until/case/function/subshell/brace-group) are disallowed when variables or expansions are involved")
    if res.has_or_list:
        violations.append("'||' chaining masks command failures and violates strict failsafe")
    if res.has_background:
        violations.append("background execution ('&') is disallowed in variable-bearing commands")

    stmts: List[Statement] = res.statements
    if not stmts:
        return violations, None

    # Every statement must have a single simple command (already checked via has_pipeline, double-check here)
    for st in stmts:
        if len(st.commands) != 1:
            violations.append("compound/pipelined statement detected; keep each step to one simple command")
            return violations, None

    idx = 0
    has_strict_preamble = False

    # Check first statement for `set -euo pipefail`
    first_stmt = stmts[0]
    first_sc = first_stmt.commands[0]
    is_set, has_all_strict, set_err = shell_analyzer.parse_set_strict_options(first_sc)
    if is_set:
        if first_stmt.negated:
            violations.append("negating 'set -euo pipefail' is forbidden")
        if set_err:
            violations.append(set_err)
        elif has_all_strict:
            has_strict_preamble = True
        else:
            violations.append("strict failsafe preamble must enable all of -e, -u, and -o pipefail (use: set -euo pipefail)")
        idx = 1
    elif require_preamble:
        violations.append("missing mandatory strict failsafe preamble 'set -euo pipefail' as the first statement")

    # Check remaining statements: 0..MAX_PURE_GUARDS pure guards, followed by at most 1 action statement
    guard_count = 0
    action_cmds: List[SimpleCommand] = []
    seen_action = False

    for st in stmts[idx:]:
        sc = st.commands[0]
        # Disallow disabling strict mode anywhere later
        later_is_set, _, later_err = shell_analyzer.parse_set_strict_options(sc)
        if later_is_set:
            if later_err:
                violations.append(later_err)
            else:
                violations.append("extra 'set' statement after preamble; keep 'set -euo pipefail' once at the start")
            continue

        if shell_analyzer.is_pure_guard_command(sc):
            if seen_action:
                violations.append("failsafe guard ('test'/'['/ '[[') must come BEFORE the action statement, not after it")
            else:
                guard_count += 1
                if guard_count > MAX_PURE_GUARDS:
                    violations.append(f"too many guard statements ({guard_count} > {MAX_PURE_GUARDS}); keep each step minimal and inspectable")
            continue

        if st.negated:
            violations.append("negating ('!') the action statement masks non-zero exit failures and violates strict failsafe")
        seen_action = True
        action_cmds.append(sc)

    if len(action_cmds) > 1:
        violations.append(
            f"found {len(action_cmds)} action statements in a single Bash tool call; "
            "run each action as a single simple statement in its own separate Bash tool call"
        )

    return violations, (action_cmds[0] if len(action_cmds) == 1 else None)


def _validate_clvar_command(res: AnalysisResult, session_id: str) -> Tuple[bool, str]:
    violations: List[str] = []
    violations.extend(_check_disallowed_findings(res))

    has_vars = bool(res.var_refs)
    struct_violations, action_sc = _check_strict_preamble_and_structure(
        res,
        require_preamble=has_vars,
    )
    violations.extend(struct_violations)

    if action_sc is None or not shell_analyzer.is_clvar_command(action_sc):
        violations.append("clvar commands must be the sole action statement in their own separate Bash tool call (never chained with other steps)")
        return False, _format_deny(violations)

    first_lit = action_sc.words[0].literal_value if (action_sc.words and action_sc.words[0].is_fully_literal) else ""
    if not first_lit or first_lit.rsplit("/", 1)[-1] != "clvar":
        violations.append("invoke 'clvar' directly without shell wrappers or prefix assignments")
        return False, _format_deny(violations)

    if action_sc.redirects:
        violations.append("shell redirections are not allowed on 'clvar' commands")

    words = action_sc.words
    if len(words) < 2 or not words[1].is_fully_literal or words[1].literal_value is None:
        violations.append("clvar requires a literal subcommand (set, set-cmd, set-glob, verify, list, unset)")
        return False, _format_deny(violations)

    sub = words[1].literal_value

    # For `verify`, `list`, `unset`, `help`: no variable references or guards allowed
    if sub in ("verify", "list", "unset", "help", "--help", "-h"):
        if res.var_refs:
            violations.append(f"'clvar {sub}' must take plain literal variable names without shell variable expansion")
        if sub == "verify":
            names, err = _extract_clvar_verify_names(words)
            if err:
                violations.append(err)
        elif sub == "unset":
            rem = words[2:]
            if rem and rem[0].is_fully_literal and rem[0].literal_value == "--":
                rem = rem[1:]
            if not rem:
                violations.append("clvar unset requires at least one variable name")
            for tok in rem:
                if not tok.is_fully_literal or not tok.literal_value:
                    violations.append("clvar unset arguments must be plain literal names")
                elif not shell_analyzer.is_valid_var_name(tok.literal_value):
                    violations.append(f"invalid variable name {tok.literal_value!r} in clvar unset")
                elif shell_analyzer.is_protected_var_name(tok.literal_value):
                    violations.append(f"variable name {tok.literal_value!r} is protected")
        elif sub == "list" and len(words) > 2:
            violations.append("clvar list takes no arguments")

        if violations:
            return False, _format_deny(violations)
        return True, ""

    # Step 1 commands: set, set-cmd, set-glob (may reference ALREADY-verified variables with strict failsafe!)
    state = state_store.load_state(session_id)
    if res.var_refs:
        violations.extend(_validate_var_refs(res.var_refs, session_id, state))

    if sub == "set":
        _validate_clvar_set_tokens(words[2:], violations)
    elif sub == "set-cmd":
        _validate_clvar_set_cmd_tokens(words[2:], violations)
    elif sub == "set-glob":
        _validate_clvar_set_glob_tokens(words[2:], violations)
    else:
        violations.append(f"unknown clvar subcommand {sub!r} (expected set, set-cmd, set-glob, verify, list, or unset)")

    if violations:
        return False, _format_deny(violations)
    return True, ""


def _validate_clvar_set_tokens(arg_tokens: List[Token], violations: List[str]) -> None:
    i = 0
    while i < len(arg_tokens):
        t = arg_tokens[i]
        if t.is_fully_literal and t.literal_value == "--allow-empty":
            i += 1
        elif t.is_fully_literal and t.literal_value == "--":
            i += 1
            break
        elif t.is_fully_literal and t.literal_value and t.literal_value.startswith("-"):
            violations.append(f"unknown option {t.literal_value!r} for clvar set")
            return
        else:
            break
    rem = arg_tokens[i:]
    if len(rem) == 3 and rem[1].is_fully_literal and rem[1].literal_value == "--":
        name_tok = rem[0]
    elif len(rem) == 2:
        name_tok = rem[0]
    else:
        violations.append("usage: clvar set [--allow-empty] NAME VALUE")
        return

    if not name_tok.is_fully_literal or not name_tok.literal_value:
        violations.append("variable NAME in 'clvar set' must be a plain literal identifier")
        return
    name = name_tok.literal_value
    if not shell_analyzer.is_valid_var_name(name):
        violations.append(f"invalid variable name {name!r} in clvar set")
    elif shell_analyzer.is_protected_var_name(name):
        violations.append(f"variable name {name!r} is protected and cannot be modified")


def _validate_clvar_set_cmd_tokens(arg_tokens: List[Token], violations: List[str]) -> None:
    i = 0
    while i < len(arg_tokens):
        t = arg_tokens[i]
        lit = t.literal_value if t.is_fully_literal else None
        if lit in ("--allow-empty", "--single-line", "--no-strip"):
            i += 1
        elif lit == "--line":
            if i + 1 >= len(arg_tokens) or not arg_tokens[i + 1].is_fully_literal:
                violations.append("clvar set-cmd --line requires an integer literal")
                return
            i += 2
        elif lit == "--":
            violations.append("missing variable NAME before '--' in clvar set-cmd")
            return
        elif lit is not None and lit.startswith("-"):
            violations.append(f"unknown option {lit!r} for clvar set-cmd")
            return
        else:
            break

    if i >= len(arg_tokens):
        violations.append("usage: clvar set-cmd [--allow-empty] [--single-line] [--line N] NAME -- CMD [ARGS...]")
        return

    name_tok = arg_tokens[i]
    if not name_tok.is_fully_literal or not name_tok.literal_value:
        violations.append("variable NAME in 'clvar set-cmd' must be a plain literal identifier")
        return
    name = name_tok.literal_value
    if not shell_analyzer.is_valid_var_name(name):
        violations.append(f"invalid variable name {name!r} in clvar set-cmd")
    elif shell_analyzer.is_protected_var_name(name):
        violations.append(f"variable name {name!r} is protected and cannot be modified")

    if i + 1 >= len(arg_tokens) or not (arg_tokens[i + 1].is_fully_literal and arg_tokens[i + 1].literal_value == "--"):
        violations.append("clvar set-cmd requires '--' between NAME and CMD")
        return

    cmd_tokens = arg_tokens[i + 2:]
    if not cmd_tokens:
        violations.append("clvar set-cmd requires a command after '--'")
        return

    if not cmd_tokens[0].is_fully_literal or not cmd_tokens[0].literal_value:
        violations.append("executable CMD in 'clvar set-cmd' must be a plain literal command name (not a variable)")
        return

    cmd_words: List[str] = []
    for tok in cmd_tokens:
        if tok.is_fully_literal and tok.literal_value is not None:
            cmd_words.append(tok.literal_value)
        else:
            cmd_words.append(tok.value)

    # For git/docker/podman/kubectl, verify the resolved subcommand token is a static literal (not hidden in a var)
    base0 = cmd_tokens[0].literal_value.rsplit("/", 1)[-1]
    sub_flag_map = {
        "git": {"-C", "-c", "--git-dir", "--work-tree", "--namespace"},
        "docker": {"-H", "--host", "--context"},
        "podman": {"-H", "--host", "--context"},
        "kubectl": {"-n", "--namespace", "--context", "--kubeconfig"},
    }
    if base0 in sub_flag_map:
        flags_with_val = sub_flag_map[base0]
        k = 1
        while k < len(cmd_tokens):
            tk = cmd_tokens[k]
            tl = tk.literal_value if tk.is_fully_literal else None
            if tl == "--":
                k += 1
                break
            if tl in flags_with_val:
                k += 2
                continue
            if tl is not None and tl.startswith("-"):
                k += 1
                continue
            break
        if k < len(cmd_tokens) and not cmd_tokens[k].is_fully_literal:
            violations.append(f"subcommand of '{base0}' in 'clvar set-cmd' must be a plain literal")
            return

    err = shell_analyzer.validate_set_cmd_target(cmd_words)
    if err:
        violations.append(err)


def _validate_clvar_set_glob_tokens(arg_tokens: List[Token], violations: List[str]) -> None:
    i = 0
    while i < len(arg_tokens):
        t = arg_tokens[i]
        lit = t.literal_value if t.is_fully_literal else None
        if lit in ("--allow-empty", "--single", "--recursive"):
            i += 1
        elif lit == "--":
            violations.append("missing variable NAME before '--' in clvar set-glob")
            return
        elif lit is not None and lit.startswith("-"):
            violations.append(f"unknown option {lit!r} for clvar set-glob")
            return
        else:
            break

    if i >= len(arg_tokens):
        violations.append("usage: clvar set-glob [--allow-empty] [--single] [--recursive] NAME -- PATTERN")
        return

    name_tok = arg_tokens[i]
    if not name_tok.is_fully_literal or not name_tok.literal_value:
        violations.append("variable NAME in 'clvar set-glob' must be a plain literal identifier")
        return
    name = name_tok.literal_value
    if not shell_analyzer.is_valid_var_name(name):
        violations.append(f"invalid variable name {name!r} in clvar set-glob")
    elif shell_analyzer.is_protected_var_name(name):
        violations.append(f"variable name {name!r} is protected and cannot be modified")

    if i + 1 >= len(arg_tokens) or not (arg_tokens[i + 1].is_fully_literal and arg_tokens[i + 1].literal_value == "--"):
        violations.append("clvar set-glob requires '--' between NAME and PATTERN")
        return

    if i + 3 != len(arg_tokens):
        violations.append("clvar set-glob accepts exactly one quoted PATTERN argument after '--'")


def _format_deny(violations: List[str]) -> str:
    bullet_lines = "\n".join(f"  - {v}" for v in violations)
    return f"Blocked by shell-var-guard:\n{bullet_lines}\n\n{WORKFLOW_GUIDE}"


def evaluate_command(command: str, session_id: str) -> Tuple[bool, str]:
    """Return (allowed, deny_reason)."""
    if not command or not command.strip():
        return True, ""

    res = shell_analyzer.analyze(command)

    # 1. Protect guard state files from direct tampering
    if res.touches_guard_state:
        return False, _format_deny([
            "direct shell access to shell-var-guard internal state or env files is forbidden; use the 'clvar' CLI instead"
        ])

    # 2. Fail closed on parse errors when potential variables/expansions exist
    if res.parse_error:
        suspect_chars = ("$", "`", "=", "~", "*", "?", "{", "[")
        if res.involves_vars_or_expansions or any(c in command for c in suspect_chars):
            return False, _format_deny([
                f"shell command could not be safely parsed ({res.parse_error}); simplify into clean, inspectable statements"
            ])
        return True, ""

    # 3. Check if any simple command invokes `clvar`
    has_clvar = any(
        shell_analyzer.is_clvar_command(sc)
        for st in res.statements
        for sc in st.commands
    )
    if has_clvar:
        return _validate_clvar_command(res, session_id)

    # 4. Plain static command with NO variables and NO shell expansions -> allow untouched
    if not res.involves_vars_or_expansions:
        return True, ""

    # 5. Variable-bearing / expansion-bearing command -> enforce full Step 3 policy
    violations: List[str] = []
    violations.extend(_check_disallowed_findings(res))

    struct_violations, _ = _check_strict_preamble_and_structure(res, require_preamble=True)
    violations.extend(struct_violations)

    state = state_store.load_state(session_id)
    violations.extend(_validate_var_refs(res.var_refs, session_id, state))

    if violations:
        return False, _format_deny(violations)
    return True, ""


def main() -> int:
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        return 0

    if payload.get("tool_name") != "Bash":
        return 0

    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        return 0

    command = str(tool_input.get("command") or "")
    session_id = str(payload.get("session_id") or "default")

    allowed, reason = evaluate_command(command, session_id)
    if not allowed:
        emit_deny(reason)
    return 0


if __name__ == "__main__":
    sys.exit(main())

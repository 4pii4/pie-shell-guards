#!/usr/bin/env python3
"""Shell lexer and structural analyzer for Claude Code shell-var-guard.

Zero-dependency parser covering POSIX sh, Bash, and Zsh quoting, escaping,
heredocs, expansions, assignments, compound statements, pipelines, strict
failsafe preambles, guard statements, and nested shell invocations.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import List, Optional, Tuple


IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
ASSIGN_WORD_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)(\[[^\]]*\])?(\+?=)(.*)$", re.DOTALL)
SPECIAL_PARAM_CHARS = set("@*#?$!-0123456789_")

# Shell keywords that introduce compound constructs or variable bindings
COMPOUND_KEYWORDS = {
    "if", "then", "elif", "else", "fi",
    "for", "select", "while", "until", "do", "done",
    "case", "esac",
    "function", "coproc",
}

VAR_BINDING_BUILTINS = {
    "export", "local", "declare", "typeset", "readonly",
    "unset", "read", "mapfile", "readarray", "let",
    "vared", "shift", "getopts", "integer", "float",
}

SOURCE_BUILTINS = {"source", "."}

SHELL_INTERPRETERS = {
    "sh", "bash", "zsh", "dash", "ksh", "ksh93", "mksh", "ash", "busybox", "fish", "csh", "tcsh",
}

COMMAND_WRAPPERS = {
    "command", "builtin", "nohup", "nice", "ionice", "stdbuf", "exec", "time", "sudo", "doas",
}

PURE_GUARD_COMMANDS = {"test", "[", "[["}

PROTECTED_VAR_NAMES = {
    "PATH", "IFS", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT",
    "BASH_ENV", "ENV", "ZDOTDIR", "SHELLOPTS", "BASHOPTS",
    "PROMPT_COMMAND", "PS4", "FPATH", "CDPATH", "GLOBIGNORE",
    "CLAUDE_ENV_FILE",
}

PROTECTED_VAR_PREFIXES = ("CLAUDE_VAR_GUARD_",)

DISALLOWED_SET_CMD_COMMANDS = {
    # Shell / evaluation / execution wrappers
    "sh", "bash", "zsh", "dash", "ksh", "ksh93", "mksh", "ash", "fish", "csh", "tcsh",
    "eval", "exec", "source", ".", "sudo", "su", "doas", "env", "xargs", "clvar",
    # Destructive / filesystem-mutating / process-mutating commands
    "rm", "rmdir", "unlink", "shred", "mv", "cp", "dd", "mkfs", "fdisk", "parted",
    "wipefs", "mount", "umount", "chmod", "chown", "chgrp", "chattr", "setfacl",
    "kill", "pkill", "killall", "truncate", "tee", "ln", "mkdir", "touch", "install",
    "reboot", "shutdown", "poweroff", "halt", "systemctl", "service",
    "iptables", "ip6tables", "nft", "ufw",
    "useradd", "userdel", "usermod", "groupadd", "groupdel", "passwd", "crontab",
    "apt", "apt-get", "dnf", "yum", "pacman", "apk", "brew", "pip", "pip3",
    "npm", "pnpm", "yarn", "cargo", "make", "cmake", "ninja", "patch", "tar", "unzip",
}

DISALLOWED_GIT_SUBCOMMANDS = {
    "push", "reset", "clean", "rm", "checkout", "switch", "commit", "merge",
    "rebase", "cherry-pick", "revert", "stash", "gc", "prune", "apply", "am",
    "init", "clone", "pull", "fetch", "add", "mv", "restore", "bisect",
    "filter-branch", "filter-repo", "update-ref", "symbolic-ref", "config",
    "remote", "submodule", "worktree", "notes", "replace",
}


def is_valid_var_name(name: str) -> bool:
    return bool(IDENT_RE.match(name))


def is_protected_var_name(name: str) -> bool:
    if name in PROTECTED_VAR_NAMES:
        return True
    return any(name.startswith(p) for p in PROTECTED_VAR_PREFIXES)


@dataclass
class VarReference:
    name: str
    raw: str
    quoted: bool
    kind: str  # "strict_nonempty" (${V:?...}), "strict_unset" (${V?...}), "unsafe_param" (${...}), "bare" ($V)
    has_nested_expansion_in_msg: bool = False
    pos: int = 0


@dataclass
class ExpansionFinding:
    kind: str  # cmd_subst, backtick, proc_subst, arith_exp, arith_cmd, glob, brace, tilde, heredoc_exp, nested_shell, var_ref, assignment, var_builtin, source_builtin
    raw: str
    detail: str = ""
    pos: int = 0


@dataclass
class Token:
    kind: str  # WORD, OP, NEWLINE, REDIR
    value: str
    pos: int
    # Detailed metadata for WORD tokens
    literal_value: Optional[str] = None  # Fully unquoted literal if no expansions exist
    is_fully_literal: bool = True
    has_unquoted_tilde: bool = False
    has_unquoted_glob: bool = False
    has_unquoted_brace: bool = False
    var_refs: List[VarReference] = field(default_factory=list)
    expansions: List[ExpansionFinding] = field(default_factory=list)
    was_quoted_any: bool = False  # True if any part of token was single/double/backslash-quoted


@dataclass
class Redirect:
    op: str
    target_token: Optional[Token] = None
    heredoc_quoted: bool = False
    heredoc_body: str = ""
    heredoc_expansions: List[ExpansionFinding] = field(default_factory=list)


@dataclass
class SimpleCommand:
    assignments: List[Tuple[str, Token]] = field(default_factory=list)
    words: List[Token] = field(default_factory=list)
    redirects: List[Redirect] = field(default_factory=list)
    is_arith_cmd: bool = False
    is_compound_keyword: Optional[str] = None
    is_subshell: bool = False
    is_brace_group: bool = False
    is_function_def: bool = False
    raw_start: int = 0


@dataclass
class Statement:
    commands: List[SimpleCommand] = field(default_factory=list)  # >1 means pipeline
    pipe_ops: List[str] = field(default_factory=list)
    terminator: str = ""  # "", ";", "\n", "&&", "||", "&"
    negated: bool = False


@dataclass
class AnalysisResult:
    command: str
    parse_error: Optional[str] = None
    statements: List[Statement] = field(default_factory=list)
    var_refs: List[VarReference] = field(default_factory=list)
    findings: List[ExpansionFinding] = field(default_factory=list)
    has_pipeline: bool = False
    has_compound: bool = False
    has_background: bool = False
    has_or_list: bool = False
    has_assignment: bool = False
    has_var_builtin: bool = False
    has_source_builtin: bool = False
    has_nested_shell_vars: bool = False
    has_eval: bool = False
    touches_guard_state: bool = False
    all_words_text: List[str] = field(default_factory=list)

    @property
    def involves_vars_or_expansions(self) -> bool:
        return bool(
            self.var_refs
            or self.findings
            or self.has_assignment
            or self.has_var_builtin
            or self.has_source_builtin
            or self.has_nested_shell_vars
            or self.has_eval
        )


def _strip_line_continuations_outside_sq(s: str) -> str:
    """Handled inline in lexer; helper unused."""
    return s


class ShellLexer:
    """POSIX/Bash/Zsh lexer tracking quotes, expansions, and heredocs."""

    def __init__(self, src: str):
        self.src = src
        self.n = len(src)
        self.i = 0
        self.tokens: List[Token] = []
        self.pending_heredocs: List[Tuple[str, bool, bool, Token]] = []  # (delim, strip_tabs, quoted, redir_tok)
        self.heredoc_results: List[Tuple[Token, bool, str, List[ExpansionFinding]]] = []
        self.parse_error: Optional[str] = None
        self.all_findings: List[ExpansionFinding] = []
        self.all_var_refs: List[VarReference] = []

    def _peek(self, offset: int = 0) -> str:
        idx = self.i + offset
        if 0 <= idx < self.n:
            return self.src[idx]
        return ""

    def _startswith(self, prefix: str) -> bool:
        return self.src.startswith(prefix, self.i)

    def _skip_line_continuation(self) -> bool:
        if self.i + 1 < self.n and self.src[self.i] == "\\" and self.src[self.i + 1] == "\n":
            self.i += 2
            return True
        return False

    def tokenize(self) -> List[Token]:
        while self.i < self.n:
            if self.parse_error:
                break
            ch = self.src[self.i]

            # Line continuation outside quotes
            if ch == "\\" and self._peek(1) == "\n":
                self.i += 2
                continue

            # Horizontal whitespace
            if ch in (" ", "\t", "\r"):
                self.i += 1
                continue

            # Newline
            if ch == "\n":
                pos = self.i
                self.i += 1
                self.tokens.append(Token("NEWLINE", "\n", pos, literal_value="\n"))
                if self.pending_heredocs:
                    self._consume_heredocs()
                continue

            # Comment (only at token boundary)
            if ch == "#":
                while self.i < self.n and self.src[self.i] != "\n":
                    self.i += 1
                continue

            # Arithmetic command (( ... )) when at command boundary
            if self._startswith("((") and self._at_command_start():
                tok = self._scan_arith_command()
                self.tokens.append(tok)
                continue

            # Operators (multi-char first)
            op = self._match_operator()
            if op is not None:
                pos = self.i
                self.i += len(op)
                if op in ("<<-", "<<"):
                    redir_tok = Token("REDIR", op, pos, literal_value=op)
                    self.tokens.append(redir_tok)
                    self._queue_heredoc(op == "<<-", redir_tok)
                elif op in ("<<<", ">>", ">&", "<&", "<>", ">|", "&>", "&>>", ">", "<"):
                    self.tokens.append(Token("REDIR", op, pos, literal_value=op))
                else:
                    self.tokens.append(Token("OP", op, pos, literal_value=op))
                continue

            # Check for fd-prefixed redirect like 2>&1, 2>/dev/null, 1>>out
            fd_redir = self._match_fd_redirect()
            if fd_redir is not None:
                pos = self.i
                self.i += len(fd_redir)
                if fd_redir.endswith("<<-") or fd_redir.endswith("<<"):
                    redir_tok = Token("REDIR", fd_redir, pos, literal_value=fd_redir)
                    self.tokens.append(redir_tok)
                    self._queue_heredoc(fd_redir.endswith("<<-"), redir_tok)
                else:
                    self.tokens.append(Token("REDIR", fd_redir, pos, literal_value=fd_redir))
                continue

            # Otherwise scan a WORD token
            tok = self._scan_word()
            self.tokens.append(tok)

        if self.pending_heredocs and not self.parse_error:
            # Unterminated heredoc at EOF (no trailing newline or missing delim)
            self._consume_heredocs()

        return self.tokens

    def _at_command_start(self) -> bool:
        if not self.tokens:
            return True
        prev = self.tokens[-1]
        if prev.kind == "NEWLINE":
            return True
        if prev.kind == "OP" and prev.value in (";", "&&", "||", "|", "|&", "&", "(", "{"):
            return True
        if prev.kind == "WORD" and prev.is_fully_literal and prev.literal_value in (
            "if", "then", "elif", "else", "while", "until", "for", "do",
            "!", "time", "coproc", "{",
        ):
            return True
        return False

    def _match_operator(self) -> Optional[str]:
        # Note: process substitution <(, >(, =( are NOT standalone redirects; they are scanned as words!
        if self._startswith("<(") or self._startswith(">("):
            return None
        for op in (
            ";;&", ";;", ";&", "&&", "||", "|&", "&>>", "&>",
            "<<<", "<<-", "<<", ">>", ">&", "<&", "<>", ">|",
            ";", "|", "&", "(", ")", ">", "<",
        ):
            if self._startswith(op):
                return op
        return None

    def _match_fd_redirect(self) -> Optional[str]:
        m = re.match(r"[0-9]+(<<<|<<-|<<|>>|>&|<&|<>|>\|>|>\||>|<)", self.src[self.i:])
        if m:
            # Make sure it's not <(...) or >(...)
            end = self.i + m.end()
            if m.group(1) in ("<", ">") and end < self.n and self.src[end] == "(":
                return None
            return m.group(0)
        return None

    def _scan_arith_command(self) -> Token:
        start = self.i
        self.i += 2  # skip "(("
        depth = 0
        while self.i < self.n:
            ch = self.src[self.i]
            if ch == "\\" and self.i + 1 < self.n:
                self.i += 2
                continue
            if ch == "'" :
                self._skip_single_quote()
                continue
            if ch == '"':
                self._skip_double_quote_simple()
                continue
            if ch == "(":
                depth += 1
                self.i += 1
                continue
            if ch == ")":
                if depth == 0 and self._peek(1) == ")":
                    self.i += 2
                    raw = self.src[start:self.i]
                    f = ExpansionFinding("arith_cmd", raw, "arithmetic command ((...))", start)
                    self.all_findings.append(f)
                    tok = Token("WORD", raw, start, literal_value=None, is_fully_literal=False)
                    tok.expansions.append(f)
                    return tok
                if depth > 0:
                    depth -= 1
                self.i += 1
                continue
            self.i += 1
        self.parse_error = f"Unclosed arithmetic command '((' at offset {start}"
        raw = self.src[start:self.i]
        f = ExpansionFinding("arith_cmd", raw, "unclosed arithmetic command", start)
        self.all_findings.append(f)
        tok = Token("WORD", raw, start, literal_value=None, is_fully_literal=False)
        tok.expansions.append(f)
        return tok

    def _skip_single_quote(self) -> None:
        self.i += 1  # skip opening '
        while self.i < self.n and self.src[self.i] != "'":
            self.i += 1
        if self.i < self.n:
            self.i += 1

    def _skip_double_quote_simple(self) -> None:
        self.i += 1
        while self.i < self.n:
            ch = self.src[self.i]
            if ch == "\\" and self.i + 1 < self.n:
                self.i += 2
                continue
            if ch == '"':
                self.i += 1
                return
            self.i += 1

    def _queue_heredoc(self, strip_tabs: bool, redir_tok: Token) -> None:
        # Skip horizontal spaces between << and delimiter
        while self.i < self.n and self.src[self.i] in (" ", "\t"):
            self.i += 1
        delim_start = self.i
        delim_chars: List[str] = []
        quoted = False
        while self.i < self.n:
            ch = self.src[self.i]
            if ch in (" ", "\t", "\n", "\r", ";", "&", "|", "(", ")", "<", ">"):
                break
            if ch == "'":
                quoted = True
                self.i += 1
                while self.i < self.n and self.src[self.i] != "'":
                    delim_chars.append(self.src[self.i])
                    self.i += 1
                if self.i >= self.n:
                    self.parse_error = f"Unclosed single quote in heredoc delimiter at offset {delim_start}"
                    return
                self.i += 1
            elif ch == '"':
                quoted = True
                self.i += 1
                while self.i < self.n and self.src[self.i] != '"':
                    if self.src[self.i] == "\\" and self.i + 1 < self.n:
                        self.i += 1
                    delim_chars.append(self.src[self.i])
                    self.i += 1
                if self.i >= self.n:
                    self.parse_error = f"Unclosed double quote in heredoc delimiter at offset {delim_start}"
                    return
                self.i += 1
            elif ch == "\\" and self.i + 1 < self.n:
                quoted = True
                self.i += 1
                delim_chars.append(self.src[self.i])
                self.i += 1
            else:
                delim_chars.append(ch)
                self.i += 1
        delim = "".join(delim_chars)
        delim_tok = Token("WORD", self.src[delim_start:self.i], delim_start, literal_value=delim, was_quoted_any=quoted)
        self.tokens.append(delim_tok)
        self.pending_heredocs.append((delim, strip_tabs, quoted, redir_tok))

    def _consume_heredocs(self) -> None:
        queue = list(self.pending_heredocs)
        self.pending_heredocs.clear()
        for delim, strip_tabs, quoted, redir_tok in queue:
            body_lines: List[str] = []
            body_start = self.i
            found_delim = False
            while self.i < self.n:
                line_start = self.i
                nl = self.src.find("\n", self.i)
                if nl == -1:
                    line = self.src[self.i:]
                    self.i = self.n
                else:
                    line = self.src[self.i:nl]
                    self.i = nl + 1
                cmp_line = line.lstrip("\t") if strip_tabs else line
                if cmp_line == delim:
                    found_delim = True
                    break
                body_lines.append(line)
            body = "\n".join(body_lines)
            if not found_delim:
                self.parse_error = f"Unterminated heredoc delimiter '{delim}'"
            expansions: List[ExpansionFinding] = []
            if not quoted and body:
                expansions = self._scan_heredoc_body(body, body_start)
                self.all_findings.extend(expansions)
            self.heredoc_results.append((redir_tok, quoted, body, expansions))

    def _scan_heredoc_body(self, body: str, base_pos: int) -> List[ExpansionFinding]:
        """Scan an unquoted heredoc body for $, backtick, $(), $((...))."""
        findings: List[ExpansionFinding] = []
        j = 0
        m = len(body)
        while j < m:
            ch = body[j]
            if ch == "\\" and j + 1 < m:
                if body[j + 1] in ("$", "`", "\\", "\n"):
                    j += 2
                    continue
                j += 1
                continue
            if ch == "`":
                end = self._find_backtick_end_in(body, j + 1)
                raw = body[j:end]
                findings.append(ExpansionFinding("heredoc_exp", raw, "backtick expansion in unquoted heredoc", base_pos + j))
                j = end
                continue
            if ch == "$":
                nxt = body[j + 1] if j + 1 < m else ""
                if nxt == "(":
                    if j + 2 < m and body[j + 2] == "(":
                        end = self._find_arith_end_in(body, j + 3)
                        raw = body[j:end]
                        findings.append(ExpansionFinding("heredoc_exp", raw, "arithmetic expansion in unquoted heredoc", base_pos + j))
                        j = end
                        continue
                    end = self._find_cmdsubst_end_in(body, j + 2)
                    raw = body[j:end]
                    findings.append(ExpansionFinding("heredoc_exp", raw, "command substitution $() in unquoted heredoc", base_pos + j))
                    j = end
                    continue
                if nxt == "{":
                    end = self._find_param_end_in(body, j + 2)
                    raw = body[j:end]
                    findings.append(ExpansionFinding("heredoc_exp", raw, "parameter expansion in unquoted heredoc", base_pos + j))
                    j = end
                    continue
                if nxt == "[":
                    end = body.find("]", j + 2)
                    end = (end + 1) if end != -1 else m
                    raw = body[j:end]
                    findings.append(ExpansionFinding("heredoc_exp", raw, "arithmetic expansion $[] in unquoted heredoc", base_pos + j))
                    j = end
                    continue
                if nxt and (nxt.isalpha() or nxt == "_" or nxt in SPECIAL_PARAM_CHARS):
                    if nxt.isalpha() or nxt == "_":
                        k = j + 2
                        while k < m and (body[k].isalnum() or body[k] == "_"):
                            k += 1
                    else:
                        k = j + 2
                    raw = body[j:k]
                    findings.append(ExpansionFinding("heredoc_exp", raw, f"variable expansion {raw} in unquoted heredoc", base_pos + j))
                    j = k
                    continue
            j += 1
        return findings

    def _find_backtick_end_in(self, s: str, start: int) -> int:
        j = start
        m = len(s)
        while j < m:
            if s[j] == "\\" and j + 1 < m:
                j += 2
                continue
            if s[j] == "`":
                return j + 1
            j += 1
        return m

    def _find_arith_end_in(self, s: str, start: int) -> int:
        j = start
        m = len(s)
        depth = 0
        while j < m:
            if s[j] == "(" :
                depth += 1
            elif s[j] == ")":
                if depth == 0 and j + 1 < m and s[j + 1] == ")":
                    return j + 2
                if depth > 0:
                    depth -= 1
            j += 1
        return m

    def _find_cmdsubst_end_in(self, s: str, start: int) -> int:
        j = start
        m = len(s)
        depth = 1
        while j < m and depth > 0:
            ch = s[j]
            if ch == "\\" and j + 1 < m:
                j += 2
                continue
            if ch == "'":
                j += 1
                while j < m and s[j] != "'":
                    j += 1
                j += 1
                continue
            if ch == '"':
                j += 1
                while j < m:
                    if s[j] == "\\" and j + 1 < m:
                        j += 2
                        continue
                    if s[j] == '"':
                        j += 1
                        break
                    j += 1
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            j += 1
        return j

    def _find_param_end_in(self, s: str, start: int) -> int:
        j = start
        m = len(s)
        depth = 1
        while j < m and depth > 0:
            ch = s[j]
            if ch == "\\" and j + 1 < m:
                j += 2
                continue
            if ch == "'":
                j += 1
                while j < m and s[j] != "'":
                    j += 1
                j += 1
                continue
            if ch == '"':
                j += 1
                while j < m:
                    if s[j] == "\\" and j + 1 < m:
                        j += 2
                        continue
                    if s[j] == '"':
                        j += 1
                        break
                    j += 1
                continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            j += 1
        return j

    def _scan_word(self) -> Token:
        start = self.i
        lit_parts: List[str] = []
        is_literal = True
        was_quoted_any = False
        var_refs: List[VarReference] = []
        expansions: List[ExpansionFinding] = []
        # Track unquoted segments for tilde/glob/brace analysis
        # Each segment: (is_unquoted: bool, text: str, offset: int)
        segments: List[Tuple[bool, str, int]] = []
        cur_unq: List[str] = []
        cur_unq_start = self.i

        def flush_unq() -> None:
            nonlocal cur_unq_start
            if cur_unq:
                segments.append((True, "".join(cur_unq), cur_unq_start))
                cur_unq.clear()

        while self.i < self.n:
            if self.parse_error:
                break
            ch = self.src[self.i]

            # Line continuation
            if ch == "\\" and self._peek(1) == "\n":
                self.i += 2
                continue

            # Process substitution <( ... ), >( ... ), =( ... )
            if ch in ("<", ">", "=") and self._peek(1) == "(":
                # For =(, only treat as zsh process substitution if at start of word (not ARR=(a b)!)
                if ch == "=" and self.i > start:
                    # This is array assignment NAME=(...), NOT zsh process subst =(cmd)
                    # Scan balanced (...) as part of assignment word
                    flush_unq()
                    arr_start = self.i
                    self.i += 2  # skip =(
                    depth = 1
                    while self.i < self.n and depth > 0:
                        c = self.src[self.i]
                        if c == "\\" and self.i + 1 < self.n:
                            self.i += 2
                            continue
                        if c == "'":
                            self._skip_single_quote()
                            continue
                        if c == '"':
                            self._skip_double_quote_simple()
                            continue
                        if c == "(":
                            depth += 1
                        elif c == ")":
                            depth -= 1
                        self.i += 1
                    is_literal = False
                    segments.append((False, self.src[arr_start:self.i], arr_start))
                    continue

                flush_unq()
                pstart = self.i
                self.i += 2
                self._scan_balanced_parens(pstart, f"process substitution {ch}(...)")
                raw = self.src[pstart:self.i]
                f = ExpansionFinding("proc_subst", raw, f"process substitution {ch}(...)", pstart)
                expansions.append(f)
                self.all_findings.append(f)
                is_literal = False
                segments.append((False, raw, pstart))
                continue

            # Word delimiters
            if ch in (" ", "\t", "\r", "\n", ";", "&", "|", "(", ")", "<", ">"):
                # Extended glob @( ), +( ), *( ), ?( ), !( )
                if ch == "(" and cur_unq and cur_unq[-1] in ("@", "+", "*", "?", "!"):
                    pstart = self.i - 1
                    self.i += 1
                    self._scan_balanced_parens(pstart, "extended glob")
                    raw = self.src[pstart:self.i]
                    f = ExpansionFinding("glob", raw, f"extended glob {raw}", pstart)
                    expansions.append(f)
                    self.all_findings.append(f)
                    is_literal = False
                    cur_unq.append(self.src[pstart + 1:self.i])
                    continue
                break

            # Single quotes '...'
            if ch == "'":
                flush_unq()
                was_quoted_any = True
                qstart = self.i
                self.i += 1
                qchars: List[str] = []
                while self.i < self.n and self.src[self.i] != "'":
                    qchars.append(self.src[self.i])
                    self.i += 1
                if self.i >= self.n:
                    self.parse_error = f"Unclosed single quote starting at offset {qstart}"
                    break
                self.i += 1
                qtext = "".join(qchars)
                lit_parts.append(qtext)
                segments.append((False, qtext, qstart))
                continue

            # ANSI-C quoting $'...'
            if ch == "$" and self._peek(1) == "'":
                flush_unq()
                was_quoted_any = True
                qstart = self.i
                self.i += 2
                qtext = self._scan_ansi_c_quote(qstart)
                lit_parts.append(qtext)
                segments.append((False, qtext, qstart))
                continue

            # Locale double quotes $"..." or normal double quotes "..."
            if ch == '"' or (ch == "$" and self._peek(1) == '"'):
                flush_unq()
                was_quoted_any = True
                qstart = self.i
                if ch == "$":
                    self.i += 2
                else:
                    self.i += 1
                dq_lit, dq_is_lit = self._scan_double_quote(qstart, var_refs, expansions)
                if dq_is_lit:
                    lit_parts.append(dq_lit)
                else:
                    is_literal = False
                segments.append((False, self.src[qstart:self.i], qstart))
                continue

            # Backslash escape outside quotes
            if ch == "\\":
                flush_unq()
                was_quoted_any = True
                esc_pos = self.i
                self.i += 1
                if self.i < self.n:
                    lit_parts.append(self.src[self.i])
                    segments.append((False, self.src[self.i], esc_pos))
                    self.i += 1
                continue

            # Backtick command substitution `...`
            if ch == "`":
                flush_unq()
                bstart = self.i
                raw = self._scan_backtick(bstart)
                f = ExpansionFinding("backtick", raw, "backtick command substitution", bstart)
                expansions.append(f)
                self.all_findings.append(f)
                is_literal = False
                segments.append((False, raw, bstart))
                continue

            # Dollar expansions (unquoted!)
            if ch == "$":
                consumed = self._scan_dollar(quoted=False, var_refs=var_refs, expansions=expansions)
                if consumed is not None:
                    flush_unq()
                    is_literal = False
                    segments.append((False, consumed, self.i - len(consumed)))
                    continue
                # Otherwise literal '$' (e.g. standalone "$" or "$/")
                if not cur_unq:
                    cur_unq_start = self.i
                cur_unq.append("$")
                lit_parts.append("$")
                self.i += 1
                continue

            # Regular unquoted char
            if not cur_unq:
                cur_unq_start = self.i
            cur_unq.append(ch)
            lit_parts.append(ch)
            self.i += 1

        flush_unq()
        raw_word = self.src[start:self.i]
        tok = Token(
            kind="WORD",
            value=raw_word,
            pos=start,
            literal_value="".join(lit_parts) if is_literal else None,
            is_fully_literal=is_literal,
            var_refs=var_refs,
            expansions=expansions,
            was_quoted_any=was_quoted_any,
        )

        # Analyze unquoted segments for tilde, glob, brace expansion
        self._analyze_unquoted_expansions(tok, segments)
        return tok

    def _scan_ansi_c_quote(self, qstart: int) -> str:
        out: List[str] = []
        while self.i < self.n:
            ch = self.src[self.i]
            if ch == "\\" and self.i + 1 < self.n:
                nxt = self.src[self.i + 1]
                mapping = {"n": "\n", "t": "\t", "r": "\r", "'": "'", "\\": "\\", '"': '"', "a": "\a", "b": "\b", "f": "\f", "v": "\v", "e": "\x1b", "E": "\x1b"}
                out.append(mapping.get(nxt, nxt))
                self.i += 2
                continue
            if ch == "'":
                self.i += 1
                return "".join(out)
            out.append(ch)
            self.i += 1
        self.parse_error = f"Unclosed ANSI-C quote $'...' starting at offset {qstart}"
        return "".join(out)

    def _scan_double_quote(
        self,
        qstart: int,
        var_refs: List[VarReference],
        expansions: List[ExpansionFinding],
    ) -> Tuple[str, bool]:
        lit: List[str] = []
        is_lit = True
        while self.i < self.n:
            if self.parse_error:
                break
            ch = self.src[self.i]
            if ch == "\\":
                nxt = self._peek(1)
                if nxt == "\n":
                    self.i += 2
                    continue
                if nxt in ("$", "`", '"', "\\"):
                    lit.append(nxt)
                    self.i += 2
                    continue
                lit.append("\\")
                self.i += 1
                continue
            if ch == '"':
                self.i += 1
                return "".join(lit), is_lit
            if ch == "`":
                bstart = self.i
                raw = self._scan_backtick(bstart)
                f = ExpansionFinding("backtick", raw, "backtick command substitution inside double quotes", bstart)
                expansions.append(f)
                self.all_findings.append(f)
                is_lit = False
                continue
            if ch == "$":
                consumed = self._scan_dollar(quoted=True, var_refs=var_refs, expansions=expansions)
                if consumed is not None:
                    is_lit = False
                    continue
                lit.append("$")
                self.i += 1
                continue
            lit.append(ch)
            self.i += 1
        self.parse_error = f"Unclosed double quote starting at offset {qstart}"
        return "".join(lit), False

    def _scan_backtick(self, bstart: int) -> str:
        self.i += 1  # skip opening `
        while self.i < self.n:
            ch = self.src[self.i]
            if ch == "\\" and self.i + 1 < self.n:
                self.i += 2
                continue
            if ch == "`":
                self.i += 1
                return self.src[bstart:self.i]
            self.i += 1
        self.parse_error = f"Unclosed backtick command substitution starting at offset {bstart}"
        return self.src[bstart:self.i]

    def _scan_balanced_parens(self, pstart: int, label: str) -> None:
        depth = 1
        while self.i < self.n and depth > 0:
            ch = self.src[self.i]
            if ch == "\\" and self.i + 1 < self.n:
                self.i += 2
                continue
            if ch == "'":
                self._skip_single_quote()
                continue
            if ch == '"':
                self._skip_double_quote_simple()
                continue
            if ch == "#":
                # comment inside $(...) only after whitespace/op
                if self.i == 0 or self.src[self.i - 1] in (" ", "\t", "\n", "(", ";", "&", "|"):
                    while self.i < self.n and self.src[self.i] != "\n":
                        self.i += 1
                    continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            self.i += 1
        if depth > 0:
            self.parse_error = f"Unclosed {label} starting at offset {pstart}"

    def _scan_dollar(
        self,
        quoted: bool,
        var_refs: List[VarReference],
        expansions: List[ExpansionFinding],
    ) -> Optional[str]:
        start = self.i
        nxt = self._peek(1)
        if not nxt:
            return None

        # Arithmetic expansion $(( ... ))
        if nxt == "(" and self._peek(2) == "(":
            self.i += 3
            depth = 0
            while self.i < self.n:
                ch = self.src[self.i]
                if ch == "\\" and self.i + 1 < self.n:
                    self.i += 2
                    continue
                if ch == "'":
                    self._skip_single_quote()
                    continue
                if ch == '"':
                    self._skip_double_quote_simple()
                    continue
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    if depth == 0 and self._peek(1) == ")":
                        self.i += 2
                        raw = self.src[start:self.i]
                        f = ExpansionFinding("arith_exp", raw, "arithmetic expansion $((...))", start)
                        expansions.append(f)
                        self.all_findings.append(f)
                        return raw
                    if depth > 0:
                        depth -= 1
                self.i += 1
            self.parse_error = f"Unclosed arithmetic expansion '$((' starting at offset {start}"
            raw = self.src[start:self.i]
            f = ExpansionFinding("arith_exp", raw, "unclosed arithmetic expansion", start)
            expansions.append(f)
            self.all_findings.append(f)
            return raw

        # Command substitution $( ... )
        if nxt == "(":
            self.i += 2
            self._scan_balanced_parens(start, "command substitution $(...)")
            raw = self.src[start:self.i]
            f = ExpansionFinding("cmd_subst", raw, "command substitution $(...)", start)
            expansions.append(f)
            self.all_findings.append(f)
            return raw

        # Legacy arithmetic $[ ... ]
        if nxt == "[":
            self.i += 2
            depth = 1
            while self.i < self.n and depth > 0:
                if self.src[self.i] == "[":
                    depth += 1
                elif self.src[self.i] == "]":
                    depth -= 1
                self.i += 1
            if depth > 0:
                self.parse_error = f"Unclosed arithmetic expansion '$[' starting at offset {start}"
            raw = self.src[start:self.i]
            f = ExpansionFinding("arith_exp", raw, "legacy arithmetic expansion $[...]", start)
            expansions.append(f)
            self.all_findings.append(f)
            return raw

        # Parameter expansion ${ ... }
        if nxt == "{":
            self.i += 2
            depth = 1
            while self.i < self.n and depth > 0:
                ch = self.src[self.i]
                if ch == "\\" and self.i + 1 < self.n:
                    self.i += 2
                    continue
                if ch == "'":
                    self._skip_single_quote()
                    continue
                if ch == '"':
                    self._skip_double_quote_simple()
                    continue
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                self.i += 1
            if depth > 0:
                self.parse_error = f"Unclosed parameter expansion '${{' starting at offset {start}"
            raw = self.src[start:self.i]
            inner = raw[2:-1] if raw.endswith("}") else raw[2:]
            vref = self._classify_braced_param(inner, raw, quoted, start)
            var_refs.append(vref)
            self.all_var_refs.append(vref)
            return raw

        # Bare $IDENT
        if nxt.isalpha() or nxt == "_":
            self.i += 2
            while self.i < self.n and (self.src[self.i].isalnum() or self.src[self.i] == "_"):
                self.i += 1
            raw = self.src[start:self.i]
            vref = VarReference(name=raw[1:], raw=raw, quoted=quoted, kind="bare", pos=start)
            var_refs.append(vref)
            self.all_var_refs.append(vref)
            return raw

        # Special parameter $0-$9, $@, $*, $?, $#, $$, $!, $-, $_
        if nxt in SPECIAL_PARAM_CHARS:
            self.i += 2
            raw = self.src[start:self.i]
            vref = VarReference(name=raw[1:], raw=raw, quoted=quoted, kind="bare", pos=start)
            var_refs.append(vref)
            self.all_var_refs.append(vref)
            return raw

        return None

    def _classify_braced_param(self, inner: str, raw: str, quoted: bool, pos: int) -> VarReference:
        # Strict non-empty failsafe: ${IDENT:?optional_msg}
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)(:\?|\?)(.*)$", inner, re.DOTALL)
        if m:
            name, op, msg = m.group(1), m.group(2), m.group(3)
            nested = self._msg_has_nested_expansion(msg)
            kind = "strict_nonempty" if op == ":?" else "strict_unset"
            return VarReference(
                name=name,
                raw=raw,
                quoted=quoted,
                kind=kind,
                has_nested_expansion_in_msg=nested,
                pos=pos,
            )

        # Extract probable variable name for helpful error reporting
        m_name = re.match(r"^[!#]?([A-Za-z_][A-Za-z0-9_]*)", inner)
        name = m_name.group(1) if m_name else inner
        return VarReference(
            name=name,
            raw=raw,
            quoted=quoted,
            kind="unsafe_param",
            pos=pos,
        )

    def _msg_has_nested_expansion(self, msg: str) -> bool:
        """Check whether a ${VAR:?msg} message contains unescaped $ or backtick."""
        j = 0
        m = len(msg)
        while j < m:
            ch = msg[j]
            if ch == "\\" and j + 1 < m:
                j += 2
                continue
            if ch in ("$", "`"):
                return True
            j += 1
        return False

    def _analyze_unquoted_expansions(self, tok: Token, segments: List[Tuple[bool, str, int]]) -> None:
        if not segments:
            return

        # 1. Tilde expansion:
        # - Start of word: first segment is unquoted and begins with '~'
        first_unq, first_txt, first_off = segments[0]
        if first_unq and first_txt.startswith("~"):
            prefix = first_txt.split("/", 1)[0]
            if prefix == "~" or re.match(r"^~([+-]|[A-Za-z0-9_.-]+)$", prefix):
                tok.has_unquoted_tilde = True
                tok.is_fully_literal = False
                f = ExpansionFinding("tilde", tok.value, f"tilde expansion '{prefix}'", first_off)
                tok.expansions.append(f)
                self.all_findings.append(f)
        # - After unquoted '=' (e.g., --dir=~/foo or VAR=~/foo)
        if not tok.has_unquoted_tilde:
            for is_unq, seg_txt, seg_off in segments:
                if is_unq and re.search(r"=~(/|$|[+-]|[A-Za-z0-9_.-]+(/|$))", seg_txt):
                    tok.has_unquoted_tilde = True
                    tok.is_fully_literal = False
                    f = ExpansionFinding("tilde", tok.value, "tilde expansion after '='", seg_off)
                    tok.expansions.append(f)
                    self.all_findings.append(f)
                    break

        # 2. Unquoted globs: *, ?, [...]
        # Skip standalone '[' or '[[' or ']' or ']]' tokens (test / conditional commands)
        is_test_bracket = tok.value in ("[", "[[", "]", "]]")
        if not is_test_bracket:
            for is_unq, seg_txt, seg_off in segments:
                if not is_unq:
                    continue
                if "*" in seg_txt or "?" in seg_txt:
                    tok.has_unquoted_glob = True
                    tok.is_fully_literal = False
                    f = ExpansionFinding("glob", tok.value, f"unquoted glob wildcard in '{tok.value}'", seg_off)
                    tok.expansions.append(f)
                    self.all_findings.append(f)
                    break
                if re.search(r"\[[^\]]+\]", seg_txt):
                    tok.has_unquoted_glob = True
                    tok.is_fully_literal = False
                    f = ExpansionFinding("glob", tok.value, f"unquoted glob character class in '{tok.value}'", seg_off)
                    tok.expansions.append(f)
                    self.all_findings.append(f)
                    break

        # 3. Unquoted brace expansion: {a,b} or {1..5} or {a..z}
        # Reconstruct unquoted brace skeleton across unquoted segments while replacing quoted segments with placeholders
        skel_parts: List[str] = []
        for is_unq, seg_txt, _ in segments:
            if is_unq:
                skel_parts.append(seg_txt)
            else:
                skel_parts.append("Q")
        skel = "".join(skel_parts)
        if "{" in skel and "}" in skel and self._has_brace_expansion(skel):
            tok.has_unquoted_brace = True
            tok.is_fully_literal = False
            f = ExpansionFinding("brace", tok.value, f"unquoted brace expansion in '{tok.value}'", tok.pos)
            tok.expansions.append(f)
            self.all_findings.append(f)

    def _has_brace_expansion(self, skel: str) -> bool:
        """Detect valid bash/zsh brace expansion {a,b} or {1..10} or {a..z}."""
        stack: List[int] = []
        for idx, ch in enumerate(skel):
            if ch == "{":
                stack.append(idx)
            elif ch == "}" and stack:
                start = stack.pop()
                inner = skel[start + 1:idx]
                if not inner:
                    continue
                # Comma list at top level inside braces
                depth = 0
                has_comma = False
                for c in inner:
                    if c == "{":
                        depth += 1
                    elif c == "}":
                        depth -= 1
                    elif c == "," and depth == 0:
                        has_comma = True
                        break
                if has_comma:
                    return True
                # Sequence expression {1..10}, {a..z}, {01..10..2}
                if re.match(r"^(-?[0-9]+\.\.-?[0-9]+(\.\.-?[0-9]+)?|[A-Za-z]\.\.[A-Za-z](\.\.-?[0-9]+)?)$", inner):
                    return True
        return False


def _extract_shell_c_script(words: List[Token]) -> List[Tuple[str, Optional[str], int]]:
    """Inspect a simple command's words for nested shell (-c) or eval invocations.

    Returns list of (shell_name, script_text_or_None_if_dynamic, pos).
    """
    results: List[Tuple[str, Optional[str], int]] = []
    if not words:
        return results

    def lit(tok: Token) -> Optional[str]:
        return tok.literal_value if tok.is_fully_literal else None

    def base_cmd(w: Optional[str]) -> str:
        if not w:
            return ""
        return w.rsplit("/", 1)[-1]

    # Walk through wrapper prefixes and also scan find -exec / xargs subcommands
    idx = 0
    n = len(words)
    while idx < n:
        w = lit(words[idx])
        b = base_cmd(w)

        # eval ...
        if b == "eval":
            rest = words[idx + 1:]
            if not rest:
                return results
            if all(t.is_fully_literal and t.literal_value is not None for t in rest):
                joined = " ".join(t.literal_value for t in rest if t.literal_value is not None)
                results.append(("eval", joined, words[idx].pos))
            else:
                results.append(("eval", None, words[idx].pos))
            return results

        # Wrapper commands (sudo, env, timeout, nice, command, builtin, nohup, exec, time)
        if b in COMMAND_WRAPPERS:
            idx += 1
            # Skip wrapper flags
            while idx < n:
                fw = lit(words[idx])
                if fw is None:
                    break
                if fw == "--":
                    idx += 1
                    break
                if fw.startswith("-"):
                    # Options taking an argument for common wrappers
                    if b in ("sudo", "doas") and fw in ("-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U"):
                        idx += 2
                        continue
                    if b == "nice" and fw == "-n":
                        idx += 2
                        continue
                    if b == "stdbuf" and fw in ("-i", "-o", "-e"):
                        idx += 2
                        continue
                    idx += 1
                    continue
                break
            continue

        if b == "timeout":
            idx += 1
            while idx < n:
                fw = lit(words[idx])
                if fw is None:
                    break
                if fw == "--":
                    idx += 1
                    break
                if fw.startswith("-"):
                    if fw in ("-k", "-s", "--kill-after", "--signal"):
                        idx += 2
                        continue
                    idx += 1
                    continue
                # Skip the duration positional arg
                idx += 1
                break
            continue

        if b == "env":
            idx += 1
            while idx < n:
                fw = lit(words[idx])
                if fw is None:
                    break
                if fw == "--":
                    idx += 1
                    break
                if fw.startswith("-"):
                    if fw in ("-S", "--split-string") and idx + 1 < n:
                        s_tok = words[idx + 1]
                        results.append(("env -S", s_tok.literal_value if s_tok.is_fully_literal else None, words[idx].pos))
                        idx += 2
                        continue
                    if fw in ("-u", "-C", "--unset", "--chdir"):
                        idx += 2
                        continue
                    idx += 1
                    continue
                if "=" in fw and IDENT_RE.match(fw.split("=", 1)[0]):
                    idx += 1
                    continue
                break
            continue

        # trap '<shell code>' SIGNAL...
        if b == "trap":
            j = idx + 1
            while j < n:
                fw = lit(words[j])
                if fw is None:
                    break
                if fw == "--":
                    j += 1
                    break
                if fw.startswith("-"):
                    j += 1
                    continue
                break
            if j < n:
                # `trap - SIG` resets trap (safe), `trap 'code' SIG` runs shell code
                action_tok = words[j]
                action_lit = lit(action_tok)
                if action_lit not in ("-", "") and j + 1 < n:
                    results.append(("trap", action_lit, words[idx].pos))
            return results

        # xargs: skip xargs flags, inspect the target command
        if b == "xargs":
            idx += 1
            while idx < n:
                fw = lit(words[idx])
                if fw is None:
                    break
                if fw == "--":
                    idx += 1
                    break
                if fw.startswith("-"):
                    if fw in ("-I", "-i", "-L", "-l", "-n", "-P", "-s", "-d", "-E", "-e", "-a", "-R"):
                        idx += 2
                        continue
                    idx += 1
                    continue
                break
            continue

        # find ... -exec / -execdir / -ok / -okdir <cmd> ... \; or +
        if b == "find":
            j = idx + 1
            while j < n:
                fw = lit(words[j])
                if fw in ("-exec", "-execdir", "-ok", "-okdir") and j + 1 < n:
                    # Collect subcommand up to ; or +
                    sub: List[Token] = []
                    k = j + 1
                    while k < n:
                        kw = lit(words[k])
                        if kw in (";", "+"):
                            break
                        sub.append(words[k])
                        k += 1
                    results.extend(_extract_shell_c_script(sub))
                    j = k + 1
                    continue
                j += 1
            return results

        # Shell interpreter: sh/bash/zsh/dash/ksh/... -c <script>
        if b in SHELL_INTERPRETERS:
            # busybox sh -c ...
            if b == "busybox" and idx + 1 < n:
                idx += 1
                continue
            j = idx + 1
            found_c = False
            while j < n:
                fw = lit(words[j])
                if fw is None:
                    break
                if fw == "--":
                    j += 1
                    break
                if fw == "-o" or fw == "+o":
                    j += 2
                    continue
                if fw.startswith(("-", "+")) and len(fw) >= 2 and not fw.startswith("--"):
                    if fw.startswith("-") and "c" in fw[1:]:
                        found_c = True
                        j += 1
                        break
                    if fw.endswith("o"):
                        j += 2
                        continue
                    j += 1
                    continue
                if fw == "--command":
                    found_c = True
                    j += 1
                    break
                if fw.startswith("--"):
                    j += 1
                    continue
                break
            if found_c and j < n:
                script_tok = words[j]
                if script_tok.is_fully_literal and script_tok.literal_value is not None:
                    results.append((b, script_tok.literal_value, words[idx].pos))
                else:
                    results.append((b, None, words[idx].pos))
            return results

        break

    return results


def _has_env_assignment_args(words: List[Token]) -> bool:
    """Detect `env K=V cmd` or `env -u VAR cmd`."""
    if not words:
        return False
    first = words[0].literal_value if words[0].is_fully_literal else None
    if not first or first.rsplit("/", 1)[-1] != "env":
        return False
    idx = 1
    n = len(words)
    while idx < n:
        w = words[idx].literal_value if words[idx].is_fully_literal else words[idx].value
        if w == "--":
            return False
        if w in ("-u", "--unset", "-i", "--ignore-environment"):
            return True
        if w.startswith("-"):
            if w in ("-C", "--chdir", "-S", "--split-string"):
                idx += 2
                continue
            idx += 1
            continue
        if "=" in w and IDENT_RE.match(w.split("=", 1)[0]):
            return True
        return False
    return False


def _touches_guard_state(command: str, words_text: List[str]) -> bool:
    markers = (
        "shell-var-guard/state",
        "shell-var-guard-state",
        "CLAUDE_VAR_GUARD_STATE_ROOT",
        "CLAUDE_VAR_GUARD_STATE_DIR",
        "CLAUDE_VAR_GUARD_ENV",
        "CLAUDE_VAR_GUARD_SESSION",
        "pending_verify.json",
    )
    for m in markers:
        if m in command:
            return True
    for w in words_text:
        for m in markers:
            if m in w:
                return True
    return False


def analyze(command: str, _depth: int = 0) -> AnalysisResult:
    """Lex and structurally analyze a shell command."""
    res = AnalysisResult(command=command)
    if _depth > 6:
        res.parse_error = "Nested shell recursion limit exceeded"
        return res

    lexer = ShellLexer(command)
    tokens = lexer.tokenize()
    res.parse_error = lexer.parse_error
    res.var_refs.extend(lexer.all_var_refs)
    res.findings.extend(lexer.all_findings)

    # Map redir tokens to their heredoc info
    heredoc_map = {id(rt): (q, body, exps) for (rt, q, body, exps) in lexer.heredoc_results}

    # Collect all word text for self-protection check
    for t in tokens:
        if t.kind == "WORD":
            res.all_words_text.append(t.literal_value if t.literal_value is not None else t.value)
    res.touches_guard_state = _touches_guard_state(command, res.all_words_text)

    # Parse tokens into Statements -> Pipelines -> SimpleCommands
    cur_stmt = Statement()
    cur_cmd = SimpleCommand(raw_start=tokens[0].pos if tokens else 0)
    expect_redir_target: Optional[Redirect] = None

    def flush_cmd() -> None:
        nonlocal cur_cmd
        if (
            cur_cmd.words
            or cur_cmd.assignments
            or cur_cmd.redirects
            or cur_cmd.is_arith_cmd
            or cur_cmd.is_compound_keyword
            or cur_cmd.is_subshell
            or cur_cmd.is_brace_group
            or cur_cmd.is_function_def
        ):
            cur_stmt.commands.append(cur_cmd)
            cur_cmd = SimpleCommand()

    def flush_stmt(term: str) -> None:
        nonlocal cur_stmt
        flush_cmd()
        if cur_stmt.commands:
            cur_stmt.terminator = term
            res.statements.append(cur_stmt)
            cur_stmt = Statement()

    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]

        # Target word for a preceding redirect
        if expect_redir_target is not None:
            if tok.kind == "WORD":
                expect_redir_target.target_token = tok
                expect_redir_target = None
                idx += 1
                continue
            expect_redir_target = None

        if tok.kind == "NEWLINE":
            flush_stmt("\n")
            idx += 1
            continue

        if tok.kind == "REDIR":
            redir = Redirect(op=tok.value)
            if id(tok) in heredoc_map:
                q, body, exps = heredoc_map[id(tok)]
                redir.heredoc_quoted = q
                redir.heredoc_body = body
                redir.heredoc_expansions = exps
            cur_cmd.redirects.append(redir)
            expect_redir_target = redir
            idx += 1
            continue

        if tok.kind == "OP":
            op = tok.value
            if op in (";", "&&", "||", "&"):
                if op == "||":
                    res.has_or_list = True
                elif op == "&":
                    res.has_background = True
                flush_stmt(op)
                idx += 1
                continue
            if op in ("|", "|&"):
                res.has_pipeline = True
                flush_cmd()
                cur_stmt.pipe_ops.append(op)
                idx += 1
                continue
            if op == "(":
                # Check for function def `foo()` (previous word + `(` + `)`)
                if len(cur_cmd.words) == 1 and idx + 1 < n and tokens[idx + 1].kind == "OP" and tokens[idx + 1].value == ")":
                    cur_cmd.is_function_def = True
                    res.has_compound = True
                    idx += 2
                    continue
                cur_cmd.is_subshell = True
                res.has_compound = True
                idx += 1
                continue
            if op == ")":
                res.has_compound = True
                idx += 1
                continue
            if op in (";;", ";&", ";;&"):
                res.has_compound = True
                flush_stmt(op)
                idx += 1
                continue

        if tok.kind == "WORD":
            # Arithmetic command (( ... ))
            if any(e.kind == "arith_cmd" for e in tok.expansions):
                cur_cmd.is_arith_cmd = True
                cur_cmd.words.append(tok)
                idx += 1
                continue

            # Command-position checks (before first real command word)
            if not cur_cmd.words:
                lit = tok.literal_value if tok.is_fully_literal else None

                # Negation prefix `!`
                if lit == "!" and not cur_cmd.assignments and not tok.was_quoted_any:
                    cur_stmt.negated = True
                    idx += 1
                    continue

                # Brace group `{` / `}`
                if lit in ("{", "}") and not tok.was_quoted_any:
                    cur_cmd.is_brace_group = True
                    res.has_compound = True
                    cur_cmd.words.append(tok)
                    idx += 1
                    continue

                # Compound keyword at command start
                if lit in COMPOUND_KEYWORDS and not tok.was_quoted_any:
                    cur_cmd.is_compound_keyword = lit
                    res.has_compound = True
                    cur_cmd.words.append(tok)
                    idx += 1
                    continue

                # Variable assignment word before command (e.g., VAR=val, VAR+=val, ARR=(a b), ARR[0]=x)
                if not tok.was_quoted_any or (not tok.value.startswith(("'", '"', "\\"))):
                    m = ASSIGN_WORD_RE.match(tok.value)
                    if m and not tok.value.startswith(("'", '"')):
                        var_name = m.group(1)
                        # Ensure the variable name itself wasn't quoted
                        if "=" in tok.value and not any(c in tok.value.split("=", 1)[0] for c in ("'", '"', "\\")):
                            cur_cmd.assignments.append((var_name, tok))
                            res.has_assignment = True
                            res.findings.append(
                                ExpansionFinding("assignment", tok.value, f"shell variable assignment '{var_name}='", tok.pos)
                            )
                            idx += 1
                            continue

            cur_cmd.words.append(tok)
            idx += 1
            continue

        idx += 1

    flush_stmt("")

    # Post-pass: inspect every SimpleCommand for builtins, env assignments, nested shells, eval
    for stmt in res.statements:
        for sc in stmt.commands:
            if not sc.words:
                continue
            first_tok = sc.words[0]
            first_lit = first_tok.literal_value if first_tok.is_fully_literal else None
            first_base = first_lit.rsplit("/", 1)[-1] if first_lit else ""

            # Unwrap `command` / `builtin` to detect hidden variable builtins (e.g. `command export X=1`)
            effective_lit = first_lit
            effective_idx = 0
            while effective_lit in ("command", "builtin") and effective_idx + 1 < len(sc.words):
                effective_idx += 1
                nxt_t = sc.words[effective_idx]
                if nxt_t.is_fully_literal and nxt_t.literal_value and nxt_t.literal_value.startswith("-"):
                    continue
                effective_lit = nxt_t.literal_value if nxt_t.is_fully_literal else None
                break

            if effective_lit in VAR_BINDING_BUILTINS:
                res.has_var_builtin = True
                res.findings.append(
                    ExpansionFinding("var_builtin", effective_lit, f"variable-binding builtin '{effective_lit}'", first_tok.pos)
                )

            if effective_lit in SOURCE_BUILTINS:
                res.has_source_builtin = True
                res.findings.append(
                    ExpansionFinding("source_builtin", effective_lit, f"shell script sourcing '{effective_lit}'", first_tok.pos)
                )

            # `printf -v VAR ...` assigns to a shell variable without '='
            if effective_lit == "printf":
                for arg in sc.words[effective_idx + 1:]:
                    al = arg.literal_value if arg.is_fully_literal else None
                    if al == "--":
                        break
                    if al == "-v" or (al and al.startswith("-v") and len(al) > 2):
                        res.has_var_builtin = True
                        res.findings.append(
                            ExpansionFinding("var_builtin", "printf -v", "variable assignment via 'printf -v'", arg.pos)
                        )
                        break
                    if al is None or not al.startswith("-"):
                        break

            # `alias name='code'` may hide shell variables/expansions expanded later in same shell
            if effective_lit == "alias":
                for arg in sc.words[effective_idx + 1:]:
                    al = arg.literal_value if arg.is_fully_literal else None
                    if al and "=" in al:
                        rhs = al.split("=", 1)[1]
                        inner = analyze(rhs, _depth=_depth + 1)
                        if inner.involves_vars_or_expansions or inner.parse_error:
                            res.has_nested_shell_vars = True
                            res.findings.append(
                                ExpansionFinding("nested_shell", "alias", "alias definition containing shell variables or expansions", arg.pos)
                            )

            # `[[ ... ]]` bash/zsh arithmetic & variable tests without '$' (e.g., [[ -v VAR ]], [[ x -eq 0 ]])
            if first_lit == "[[":
                inner_words = sc.words[1:-1] if (len(sc.words) >= 2 and sc.words[-1].literal_value == "]]") else sc.words[1:]
                for j_w, wt in enumerate(inner_words):
                    wl = wt.literal_value if wt.is_fully_literal else None
                    if wl in ("-v", "-R") and j_w + 1 < len(inner_words):
                        target_w = inner_words[j_w + 1]
                        target_l = target_w.literal_value if target_w.is_fully_literal else target_w.value
                        res.findings.append(
                            ExpansionFinding("var_builtin", f"[[ {wl} {target_l} ]]", f"variable introspection test '{wl} {target_l}' inside [[ ... ]]", wt.pos)
                        )
                    if wl in ("-eq", "-ne", "-lt", "-le", "-gt", "-ge"):
                        for side_idx in (j_w - 1, j_w + 1):
                            if 0 <= side_idx < len(inner_words):
                                st_tok = inner_words[side_idx]
                                if st_tok.is_fully_literal and st_tok.literal_value is not None:
                                    sv = st_tok.literal_value.strip()
                                    if not re.match(r"^[+-]?[0-9]+$", sv):
                                        res.findings.append(
                                            ExpansionFinding(
                                                "arith_cmd",
                                                f"[[ ... {sv} {wl} ... ]]",
                                                f"implicit variable arithmetic '{sv}' inside [[ ... {wl} ... ]]",
                                                st_tok.pos,
                                            )
                                        )

            # `set -- ...` (setting positional parameters) vs `set -euo pipefail`
            if effective_lit == "set":
                for arg in sc.words[effective_idx + 1:]:
                    al = arg.literal_value if arg.is_fully_literal else None
                    if al == "--" or (al is not None and not al.startswith(("-", "+")) and sc.words[effective_idx + 1:][0] is arg):
                        # Check if previous arg was -o or +o
                        pass
                if _is_set_positional_params(sc.words[effective_idx:]):
                    res.has_var_builtin = True
                    res.findings.append(
                        ExpansionFinding("var_builtin", "set --", "setting positional parameters with 'set'", first_tok.pos)
                    )

            # `env K=V cmd` or `env -u VAR cmd`
            if _has_env_assignment_args(sc.words):
                res.has_assignment = True
                res.findings.append(
                    ExpansionFinding("assignment", "env", "inline environment assignment via 'env'", first_tok.pos)
                )

            # `for VAR in ...` / `select VAR in ...`
            if sc.is_compound_keyword in ("for", "select"):
                res.has_assignment = True
                res.findings.append(
                    ExpansionFinding("assignment", sc.is_compound_keyword, f"loop variable binding '{sc.is_compound_keyword}'", first_tok.pos)
                )

            # Nested shell (`sh -c`, `bash -c`, `zsh -c`, `eval`, `find -exec sh -c`, `xargs bash -c`)
            nested_calls = _extract_shell_c_script(sc.words)
            # Also catch `sh`/`bash`/`zsh` fed via here-string (`<<<`) or heredoc (`<<`)
            if first_base in SHELL_INTERPRETERS:
                for rd in sc.redirects:
                    if rd.op.endswith("<<<") and rd.target_token is not None:
                        inner_txt = rd.target_token.literal_value if rd.target_token.is_fully_literal else None
                        nested_calls.append((first_base, inner_txt, rd.target_token.pos))
                    elif rd.op.endswith(("<<", "<<-")) and rd.heredoc_body:
                        nested_calls.append((first_base, rd.heredoc_body, first_tok.pos))
            # Also catch piping inline strings into a shell interpreter (e.g. `echo 'echo $HOME' | bash`)
            if len(stmt.commands) > 1 and first_base in SHELL_INTERPRETERS and sc is not stmt.commands[0]:
                res.has_nested_shell_vars = True
                res.findings.append(
                    ExpansionFinding(
                        "nested_shell",
                        f"| {first_base}",
                        f"piping code directly into shell interpreter '{first_base}' hides variable/expansion inspection",
                        first_tok.pos,
                    )
                )
            for sh_name, inner_script, pos in nested_calls:
                if sh_name == "eval":
                    res.has_eval = True
                    if inner_script is None:
                        res.has_nested_shell_vars = True
                        res.findings.append(
                            ExpansionFinding("nested_shell", "eval", "dynamic 'eval' invocation", pos)
                        )
                    else:
                        inner = analyze(inner_script, _depth=_depth + 1)
                        if inner.involves_vars_or_expansions or inner.parse_error:
                            res.has_nested_shell_vars = True
                            res.findings.append(
                                ExpansionFinding("nested_shell", f"eval {inner_script!r}", "eval containing shell variables/expansions", pos)
                            )
                        else:
                            # Even static eval is dynamic shell re-evaluation; flag as eval
                            res.findings.append(
                                ExpansionFinding("nested_shell", f"eval {inner_script!r}", "'eval' re-evaluates shell code dynamically", pos)
                            )
                else:
                    if inner_script is None:
                        res.has_nested_shell_vars = True
                        res.findings.append(
                            ExpansionFinding("nested_shell", f"{sh_name} -c ...", f"dynamic script passed to '{sh_name} -c'", pos)
                        )
                    else:
                        inner = analyze(inner_script, _depth=_depth + 1)
                        if inner.involves_vars_or_expansions or inner.parse_error:
                            res.has_nested_shell_vars = True
                            res.findings.append(
                                ExpansionFinding(
                                    "nested_shell",
                                    f"{sh_name} -c",
                                    f"nested '{sh_name} -c' contains shell variables or expansions",
                                    pos,
                                )
                            )

    return res


def _is_set_positional_params(words: List[Token]) -> bool:
    """Return True if `set ...` sets positional parameters rather than only shell options."""
    i = 1
    n = len(words)
    while i < n:
        w = words[i].literal_value if words[i].is_fully_literal else None
        if w is None:
            return True
        if w == "--":
            return True
        if w in ("-o", "+o"):
            i += 2
            continue
        if w.startswith(("-", "+")) and len(w) >= 2:
            if w.endswith("o"):
                i += 2
                continue
            i += 1
            continue
        # Non-option positional arg
        return True
    return False


def parse_set_strict_options(sc: SimpleCommand) -> Tuple[bool, bool, str]:
    """Analyze a `set ...` command.

    Returns (is_set_cmd, has_all_strict_euo_pipefail, disable_violation_msg).
    """
    if sc.assignments or sc.redirects or not sc.words:
        return False, False, ""
    first = sc.words[0].literal_value if sc.words[0].is_fully_literal else None
    if first != "set":
        return False, False, ""

    has_e = False
    has_u = False
    has_pipefail = False
    i = 1
    n = len(sc.words)
    while i < n:
        tok = sc.words[i]
        if not tok.is_fully_literal or tok.literal_value is None:
            return True, False, "dynamic argument in 'set'"
        w = tok.literal_value
        if w == "-o":
            if i + 1 >= n or not sc.words[i + 1].is_fully_literal:
                return True, False, "missing option name after 'set -o'"
            opt = sc.words[i + 1].literal_value
            if opt == "errexit":
                has_e = True
            elif opt == "nounset":
                has_u = True
            elif opt == "pipefail":
                has_pipefail = True
            i += 2
            continue
        if w == "+o":
            if i + 1 < n and sc.words[i + 1].is_fully_literal:
                opt = sc.words[i + 1].literal_value
                if opt in ("errexit", "nounset", "pipefail"):
                    return True, False, f"disabling strict option '{opt}' with 'set +o {opt}' is forbidden"
            i += 2
            continue
        if w.startswith("+") and len(w) >= 2:
            flags = w[1:]
            if "e" in flags or "u" in flags or "o" in flags:
                return True, False, f"disabling strict mode via 'set {w}' is forbidden"
            i += 1
            continue
        if w.startswith("-") and w != "--" and len(w) >= 2:
            flags = w[1:]
            if "e" in flags:
                has_e = True
            if "u" in flags:
                has_u = True
            if "o" in flags:
                # e.g. `set -euo pipefail` (o must be last flag, next arg is option name)
                if flags.endswith("o"):
                    if i + 1 >= n or not sc.words[i + 1].is_fully_literal:
                        return True, False, "missing option name after '-o'"
                    opt = sc.words[i + 1].literal_value
                    if opt == "errexit":
                        has_e = True
                    elif opt == "nounset":
                        has_u = True
                    elif opt == "pipefail":
                        has_pipefail = True
                    i += 2
                    continue
                return True, False, f"malformed '-o' option in 'set {w}'"
            i += 1
            continue
        return True, False, f"unexpected argument '{w}' in 'set'"

    return True, (has_e and has_u and has_pipefail), ""


def is_pure_guard_command(sc: SimpleCommand) -> bool:
    """Return True if sc is a side-effect-free test / [ / [[ guard statement."""
    if sc.assignments or sc.redirects or not sc.words:
        return False
    first = sc.words[0].literal_value if sc.words[0].is_fully_literal else None
    if first not in PURE_GUARD_COMMANDS:
        return False
    if first == "[":
        last = sc.words[-1].literal_value if sc.words[-1].is_fully_literal else None
        if last != "]":
            return False
    if first == "[[":
        last = sc.words[-1].literal_value if sc.words[-1].is_fully_literal else None
        if last != "]]":
            return False
    return True


def is_clvar_command(sc: SimpleCommand) -> bool:
    """Return True if the simple command invokes `clvar` (directly or via a wrapper)."""
    if not sc.words:
        return False
    idx = 0
    n = len(sc.words)
    while idx < n:
        tok = sc.words[idx]
        lit = tok.literal_value if tok.is_fully_literal else None
        if not lit:
            return False
        base = lit.rsplit("/", 1)[-1]
        if base == "clvar":
            return True
        if base in COMMAND_WRAPPERS or base == "env":
            idx += 1
            while idx < n:
                fw = sc.words[idx].literal_value if sc.words[idx].is_fully_literal else None
                if fw is None:
                    return False
                if fw == "--":
                    idx += 1
                    break
                if fw.startswith("-"):
                    idx += 1
                    continue
                if base == "env" and "=" in fw and IDENT_RE.match(fw.split("=", 1)[0]):
                    idx += 1
                    continue
                break
            continue
        return False
    return False


def validate_set_cmd_target(cmd_words: List[str]) -> Optional[str]:
    """Check whether the target command in `clvar set-cmd NAME -- CMD ...` is read-only/safe.

    Returns an error reason string if disallowed, or None if allowed.
    """
    if not cmd_words:
        return "clvar set-cmd requires a command after '--'"

    prog = cmd_words[0]
    base = prog.rsplit("/", 1)[-1]

    if base in DISALLOWED_SET_CMD_COMMANDS:
        return (
            f"command '{base}' is not allowed inside 'clvar set-cmd' "
            "(Step 1 set-cmd is restricted to simple read-only commands, not mutating commands or shell wrappers)"
        )

    args = cmd_words[1:]

    # Git mutating subcommands
    if base == "git":
        sub = _first_non_flag_arg(args, flags_with_val={"-C", "-c", "--git-dir", "--work-tree", "--namespace"})
        if sub in DISALLOWED_GIT_SUBCOMMANDS:
            return f"'git {sub}' is mutating and not allowed inside 'clvar set-cmd'"
        if sub == "tag" and any(a in ("-d", "--delete", "-a", "-s", "-u", "-f", "--force") for a in args):
            return "'git tag' mutation flags are not allowed inside 'clvar set-cmd'"
        if sub == "branch" and any(a in ("-d", "-D", "-m", "-M", "-c", "-C", "--delete", "--move", "--copy") for a in args):
            return "'git branch' mutation flags are not allowed inside 'clvar set-cmd'"

    # sed in-place editing
    if base == "sed":
        for a in args:
            if a == "-i" or a.startswith("-i") or a == "--in-place" or a.startswith("--in-place="):
                return "'sed -i' in-place editing is not allowed inside 'clvar set-cmd'"

    # perl / ruby in-place editing
    if base in ("perl", "ruby"):
        for a in args:
            if a == "-i" or a.startswith("-i"):
                return f"'{base} -i' in-place editing is not allowed inside 'clvar set-cmd'"

    # find mutating/exec actions
    if base == "find":
        for a in args:
            if a in ("-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls"):
                return f"'find {a}' is not allowed inside 'clvar set-cmd'"

    # curl / wget mutating/file-writing flags
    if base == "curl":
        for i, a in enumerate(args):
            if a in ("-o", "-O", "--output", "--remote-name", "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "-F", "--form", "-T", "--upload-file"):
                return f"'curl {a}' is not allowed inside 'clvar set-cmd'"
            if a in ("-X", "--request") and i + 1 < len(args):
                if args[i + 1].upper() not in ("GET", "HEAD"):
                    return f"'curl -X {args[i + 1]}' is not allowed inside 'clvar set-cmd'"

    if base == "wget":
        for a in args:
            if a in ("--post-data", "--post-file", "--method"):
                return f"'wget {a}' is not allowed inside 'clvar set-cmd'"
        if not any(a in ("-qO-", "-O-") for a in args) and not (
            "-O" in args and args.index("-O") + 1 < len(args) and args[args.index("-O") + 1] == "-"
        ):
            return "'wget' inside 'clvar set-cmd' must write to stdout ('-O -'), not create files"

    # docker / podman / kubectl mutating subcommands
    if base in ("docker", "podman"):
        sub = _first_non_flag_arg(args, flags_with_val={"-H", "--host", "--context"})
        if sub not in ("ps", "images", "inspect", "logs", "version", "info", "stats", "top", "port", "diff", "history"):
            return f"'{base} {sub or ''}' is not in the read-only allowlist for 'clvar set-cmd'"

    if base == "kubectl":
        sub = _first_non_flag_arg(args, flags_with_val={"-n", "--namespace", "--context", "--kubeconfig"})
        if sub not in ("get", "describe", "logs", "version", "cluster-info", "config", "api-resources", "top", "explain"):
            return f"'kubectl {sub or ''}' is not in the read-only allowlist for 'clvar set-cmd'"

    return None


def _first_non_flag_arg(args: List[str], flags_with_val: set) -> Optional[str]:
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            return args[i + 1] if i + 1 < len(args) else None
        if a in flags_with_val:
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return a
    return None

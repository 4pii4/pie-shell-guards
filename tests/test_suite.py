#!/usr/bin/env python3
"""Comprehensive unit, adversarial, installer, and real-shell (bash + zsh)
end-to-end integration test suite for pie-shell-guards."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid

REPO_ROOT = Path(__file__).resolve().parent.parent
GUARD_ROOT = REPO_ROOT / "hooks" / "shell-var-guard"
sys.path.insert(0, str(GUARD_ROOT))

import hook_pre_tool_use  # noqa: E402
import shell_analyzer  # noqa: E402
import state_store  # noqa: E402


def run_hook(script: str, payload: dict, env_extra: dict | None = None) -> tuple[int, str, str]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(
        [sys.executable, str(GUARD_ROOT / script)],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        env=env,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def pre_hook_decision(
    command: str,
    session_id: str,
    tool_name: str = "Bash",
    env_extra: dict | None = None,
) -> tuple[str, str]:
    rc, out, err = run_hook(
        "hook_pre_tool_use.py",
        {
            "session_id": session_id,
            "hook_event_name": "PreToolUse",
            "tool_name": tool_name,
            "tool_input": {"command": command},
        },
        env_extra=env_extra,
    )
    assert rc == 0, f"PreToolUse exited {rc}: {err}"
    if not out.strip():
        return "allow", ""
    data = json.loads(out)
    hso = data.get("hookSpecificOutput", {})
    return hso.get("permissionDecision", "allow"), hso.get("permissionDecisionReason", "")


class TestAnalyzerAndPreHook(unittest.TestCase):
    def setUp(self) -> None:
        self.state_tmp = Path(tempfile.mkdtemp(prefix="clvar-unit-state-"))
        self._old_state_env = os.environ.get("CLAUDE_VAR_GUARD_STATE_ROOT")
        os.environ["CLAUDE_VAR_GUARD_STATE_ROOT"] = str(self.state_tmp)
        self.sid = f"test-unit-{uuid.uuid4().hex[:10]}"
        state_store.init_session(self.sid, reset=True)
        self.hook_env = {"CLAUDE_VAR_GUARD_STATE_ROOT": str(self.state_tmp)}

    def tearDown(self) -> None:
        if self._old_state_env is None:
            os.environ.pop("CLAUDE_VAR_GUARD_STATE_ROOT", None)
        else:
            os.environ["CLAUDE_VAR_GUARD_STATE_ROOT"] = self._old_state_env
        shutil.rmtree(self.state_tmp, ignore_errors=True)

    def _seed_verified(self, name: str, value: str, allow_empty: bool = False) -> None:
        state_store.set_session_var(self.sid, name, value, allow_empty=allow_empty)
        state_store.write_pending_verify(
            self.sid,
            {
                name: {
                    "sha256": state_store.sha256_str(value),
                    "source": "session-var",
                    "allow_empty": allow_empty,
                    "redacted": False,
                }
            },
        )
        state_store.promote_pending_verify(self.sid, [name], tool_use_id="toolu_test")

    def test_non_bash_tools_ignored(self) -> None:
        dec, _ = pre_hook_decision('rm -rf "$FOO"', self.sid, tool_name="Write", env_extra=self.hook_env)
        self.assertEqual(dec, "allow")

    def test_false_positive_resistance_plain_commands(self) -> None:
        allowed_cmds = [
            "git status",
            "git log --oneline -n 10",
            "git log HEAD~3..HEAD --oneline",
            "git diff HEAD^..HEAD",
            "ls -la ./mods",
            "mkdir -p ./backup/2026-12-15",
            "mv -- './mods/foo.jar' './backup/foo.jar'",
            "find ./mods -maxdepth 1 -name '*.jar' | sort | tail -n 1",
            "awk '{print $1, $NF}' server.properties",
            "awk -v x=10 '{print x}' server.properties",
            """jq -r '.items[] | "\\(.name)"' data.json""",
            "grep -E '^[0-9]+$' server.properties",
            "rg -n 'TreeFeller' ./inspection",
            "echo 'cost is $5 and `id` and $(whoami) and {a,b} and ~/x and *.jar'",
            r'echo "\$FOO \`id\` \$(whoami)"',
            r"echo \* \? \[a\] \{1,2\} \~",
            "printf '%s\\n' $'hello\\nworld\\t$FOO'",
            "cat <<'EOF'\n$HOME $(whoami) `id`\nEOF",
            'cat <<"EOF"\n$HOME $(whoami)\nEOF',
            "cat <<\\EOF\n$HOME\nEOF",
            "cat <<EOF\nplain literal text with no expansions\nEOF",
            "git status # comment mentioning $HOME $(date) `id`",
            "dd if=/dev/zero of=/dev/null bs=1 count=1",
            "make CC=gcc CFLAGS='-O2'",
            "chmod u=rwx,go=rx script.sh",
            "find . -name '*.txt' -exec ls -la {} \\;",
            "[ -f server.properties ] && echo ok",
            "test -d ./mods",
            "echo '{single_no_comma}'",
            "echo {single_no_comma}",
            "echo {}",
            "python3 -c 'x = [1, 2]; print(f\"${x}\")'",
            "curl -fsSL 'https://example.com/api?a=1&b=2'",
            "bash -c 'ls -la'",
            "ls -la && git status",
        ]
        for cmd in allowed_cmds:
            with self.subTest(cmd=cmd):
                dec, reason = pre_hook_decision(cmd, self.sid, env_extra=self.hook_env)
                self.assertEqual(dec, "allow", f"Expected ALLOW for {cmd!r}, got DENY:\n{reason}")

    def test_true_positives_disallowed_expansions_and_vars(self) -> None:
        denied_cmds = [
            # Command substitutions & backticks
            'rm -rf "$(find . -name tmp)"',
            "echo $(date +%F)",
            'echo "prefix-$(git rev-parse --short HEAD)-suffix"',
            'echo "$(basename "$(pwd)")"',
            'clvar set X "$(date)"',
            "echo `whoami`",
            'echo "hi `date +%F`"',
            'X=`pwd`; ls "$X"',
            # Process substitution
            "diff <(ls a) <(ls b)",
            "tee >(cat) < file",
            "cat =(date)",
            # Arithmetic
            "echo $((1 + 2))",
            "echo $((COUNT + 1))",
            "(( x++ ))",
            "echo $[1 + 2]",
            "let x=1",
            # Raw assignments & variable builtins
            "FOO=bar",
            'FOO=bar; echo "$FOO"',
            'FOO=bar && echo "$FOO"',
            "FOO=bar python3 script.py",
            "FOO+=bar",
            "ARR=(a b c)",
            "ARR[0]=x",
            "export FOO=bar",
            "declare -r FOO=bar",
            "local FOO=bar",
            "typeset FOO=bar",
            "readonly FOO=bar",
            "unset FOO",
            "read -r FOO",
            "mapfile -t LINES < file",
            "readarray -t LINES < file",
            "set -- a b c",
            "env FOO=bar python3 script.py",
            "env -u HOME cmd",
            "source ./env.sh",
            ". ./env.sh",
            "command export FOO=bar",
            "builtin read FOO",
            # Unquoted globs, braces, tilde
            "rm -rf mods/*.jar",
            "ls file?.txt",
            "ls file[0-9].txt",
            "ls @(foo|bar)",
            "touch file_{1..5}.txt",
            "cp foo.{txt,bak}",
            "ls ~/.claude",
            "ls ~root",
            "python3 --dir=~/work",
            # Unquoted heredoc with expansions
            "cat <<EOF\nhello $USER\nEOF",
            "cat <<EOF\n$(date)\nEOF",
            "cat <<-EOF\n\t`id`\nEOF",
            # Nested shells & eval
            "bash -c 'echo $HOME'",
            "sh -c 'rm -rf \"$(pwd)/x\"'",
            "zsh -lc 'FOO=1; echo $FOO'",
            "bash -euo pipefail -c 'echo $HOME'",
            "sudo bash -c 'echo $HOME'",
            "timeout 5 sh -c 'echo $HOME'",
            "find . -name '*.txt' -exec sh -c 'rm \"$1\"' _ {} \\;",
            "xargs -I{} bash -c 'echo \"$1\"' _ {}",
            "eval 'echo $HOME'",
            "eval 'ls'",
            "bash <<< 'echo $HOME'",
            "bash <<'EOF'\necho $HOME\nEOF",
            "echo 'echo $HOME' | bash",
            "printf 'rm -rf \"$X\"\\n' | sh",
            # Unclosed / malformed with suspicious chars
            'echo "$FOO',
            "echo $(date",
            # Red-team bypasses
            "if (( x > 0 )); then echo hi; fi",
            "while (( i++ < 10 )); do echo hi; done",
            "for (( i=0; i<3; i++ )); do echo hi; done",
            "printf -v MYVAR '%s' 'hello'",
            "trap 'rm -rf \"$X\"' EXIT",
            "alias boom='rm -rf \"$X\"'",
            "env -S 'FOO=bar python3 script.py'",
            "env -S 'bash -c \"echo $HOME\"'",
            "[[ -v HOME ]]",
            "[[ count -eq 0 ]]",
            "cat <<'EOF'\nhello\nEOF\nrm -rf \"$FOO\"",
            'cat <<< "$FOO"',
            'cat <<< "$(date)"',
        ]
        for cmd in denied_cmds:
            with self.subTest(cmd=cmd):
                dec, _ = pre_hook_decision(cmd, self.sid, env_extra=self.hook_env)
                self.assertEqual(dec, "deny", f"Expected DENY for {cmd!r}, got ALLOW!")

    def test_verified_var_strict_failsafe_and_structure_rules(self) -> None:
        self._seed_verified("TARGET", "/tmp/safe-target")
        self._seed_verified("EMPTY_OK", "", allow_empty=True)

        valid = [
            'set -euo pipefail\nls -la -- "${TARGET:?TARGET is unset or empty}"',
            'set -euo pipefail; ls -la -- "${TARGET:?}"',
            'set -euo pipefail\ntest -d "${TARGET:?}"\nls -la -- "${TARGET:?}"',
            'set -euo pipefail\n[ -n "${TARGET:?}" ]\n[[ "${TARGET:?}" != "/" ]]\nls -la -- "${TARGET:?}"',
            'set -euo pipefail\n! test -e "${TARGET:?}"\nmkdir -- "${TARGET:?}"',
            'set -e -u -o pipefail; echo "${TARGET:?}"',
            'set -euo pipefail; printf "%s\\n" "${EMPTY_OK?EMPTY_OK is unset}"',
            'set -euo pipefail; clvar set-cmd BASE -- basename "${TARGET:?}"',
        ]
        for cmd in valid:
            with self.subTest(valid_cmd=cmd):
                dec, reason = pre_hook_decision(cmd, self.sid, env_extra=self.hook_env)
                self.assertEqual(dec, "allow", f"Expected ALLOW for {cmd!r}, got DENY:\n{reason}")

        invalid = [
            'ls -la -- "${TARGET:?}"',
            'set -e; ls -la -- "${TARGET:?}"',
            'set -eu; ls -la -- "${TARGET:?}"',
            'set -euo pipefail; set +u; ls -la -- "${TARGET:?}"',
            'set -euo pipefail; set +o pipefail; ls -la -- "${TARGET:?}"',
            'set -euo pipefail; ls -la -- "$TARGET"',
            'set -euo pipefail; ls -la -- "${TARGET}"',
            'set -euo pipefail; ls -la -- "${TARGET:-/tmp}"',
            'set -euo pipefail; ls -la -- "${TARGET%.txt}"',
            'set -euo pipefail; ls -la -- ${TARGET:?}',
            'set -euo pipefail; ls -la -- "${TARGET:?$(whoami)}"',
            'set -euo pipefail; ls -la -- "${TARGET?}"',
            'set -euo pipefail; ls -la -- "${UNVERIFIED:?}"',
            'set -euo pipefail; ls -la -- "${TARGET:?}" | head -n 5',
            'set -euo pipefail; cp "${TARGET:?}" a; rm "${TARGET:?}"',
            'set -euo pipefail; ls "${TARGET:?}" || true',
            'set -euo pipefail; ! rm "${TARGET:?}"',
            'set -euo pipefail; ls "${TARGET:?}" &',
            'set -euo pipefail; (ls "${TARGET:?}")',
            'set -euo pipefail; if test -d "${TARGET:?}"; then ls "${TARGET:?}"; fi',
            'set -euo pipefail; for x in a b; do ls "${TARGET:?}"; done',
            'set -euo pipefail; ls "${TARGET:?}"; test -d "${TARGET:?}"',
            'set -euo pipefail; test -n "${TARGET:?}"; test -d "${TARGET:?}"; test -r "${TARGET:?}"; test -x "${TARGET:?}"; ls "${TARGET:?}"',
            'set -euo pipefail; echo "$1"',
            'set -euo pipefail; clvar set-cmd BASE -- "${TARGET:?}" foo',
            'set -euo pipefail; clvar set-cmd X -- git -C /tmp "${TARGET:?}"',
            'set -euo pipefail; ls > "$TARGET"',
            'set -euo pipefail; ls > "$(whoami)"',
        ]
        for cmd in invalid:
            with self.subTest(invalid_cmd=cmd):
                dec, _ = pre_hook_decision(cmd, self.sid, env_extra=self.hook_env)
                self.assertEqual(dec, "deny", f"Expected DENY for {cmd!r}, got ALLOW!")

    def test_clvar_policy_and_tamper_protection(self) -> None:
        denied = [
            "clvar set A '1' && clvar verify A",
            'clvar verify A && set -euo pipefail && echo "${A:?}"',
            "clvar set A '1'; clvar set B '2'",
            "clvar set PATH '/evil'",
            "clvar set IFS ':'",
            "clvar set CLAUDE_VAR_GUARD_SESSION 'fake'",
            "clvar set-cmd X -- rm -rf /tmp/foo",
            "clvar set-cmd X -- bash -c 'date'",
            "clvar set-cmd X -- git push origin main",
            "clvar set-cmd X -- sed -i 's/a/b/' file",
            "clvar set-cmd X -- find . -delete",
            "clvar set-cmd X -- find . -exec echo {} ';'",
            "clvar set-cmd X -- curl -X DELETE 'https://example.com'",
            "clvar set-cmd X -- date > out.txt",
            "command clvar set X '1'",
            "clvar set-glob X -- *.jar",
            'clvar verify "$FOO"',
            "clvar list && echo done",
            "rm -rf /tmp/.claude/hooks/shell-var-guard/state",
            "cat /tmp/.claude/shell-var-guard-state/abc/state.json",
            'echo "export X=1" >> "$CLAUDE_VAR_GUARD_ENV"',
        ]
        for cmd in denied:
            with self.subTest(cmd=cmd):
                dec, _ = pre_hook_decision(cmd, self.sid, env_extra=self.hook_env)
                self.assertEqual(dec, "deny", f"Expected DENY for {cmd!r}, got ALLOW!")

        allowed = [
            "clvar set MY_VAR 'hello world'",
            "clvar set FLAGS '-la'",
            "clvar set-cmd --single-line HEAD_SHA -- git rev-parse --short HEAD",
            "clvar set-glob --single MOD_JAR -- 'mods/*.jar'",
            "clvar verify MY_VAR",
            "clvar verify --redact --single-line API_KEY",
            "clvar list",
            "clvar unset MY_VAR",
        ]
        for cmd in allowed:
            with self.subTest(cmd=cmd):
                dec, reason = pre_hook_decision(cmd, self.sid, env_extra=self.hook_env)
                self.assertEqual(dec, "allow", f"Expected ALLOW for {cmd!r}, got DENY:\n{reason}")


class TestEndToEndRealShells(unittest.TestCase):
    def setUp(self) -> None:
        self.sid = f"test-e2e-{uuid.uuid4().hex[:10]}"
        self.tmpdir = Path(tempfile.mkdtemp(prefix="clvar-e2e-"))
        self.state_tmp = self.tmpdir / "guard-state"
        self.env_file = self.tmpdir / "claude_env.sh"
        self.base_env = {"CLAUDE_VAR_GUARD_STATE_ROOT": str(self.state_tmp)}

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _session_start(self, source: str = "startup") -> None:
        env = dict(self.base_env)
        env["CLAUDE_ENV_FILE"] = str(self.env_file)
        rc, _, err = run_hook(
            "hook_session_start.py",
            {"session_id": self.sid, "hook_event_name": "SessionStart", "source": source},
            env_extra=env,
        )
        self.assertEqual(rc, 0, f"SessionStart failed: {err}")
        self.assertTrue(self.env_file.exists())

    def _run_claude_bash_turn(
        self,
        shell_bin: str,
        command: str,
        extra_env: dict | None = None,
    ) -> tuple[str, int, str, str]:
        dec, reason = pre_hook_decision(command, self.sid, env_extra=self.base_env)
        if dec != "allow":
            return "denied", -1, "", reason

        env = os.environ.copy()
        env.update(self.base_env)
        if extra_env:
            env.update(extra_env)

        wrapped = f'. "{self.env_file}"\n{command}\n'
        proc = subprocess.run(
            [shell_bin, "-c", wrapped],
            cwd=str(self.tmpdir),
            text=True,
            capture_output=True,
            env=env,
            check=False,
        )
        tool_use_id = f"toolu_{uuid.uuid4().hex[:8]}"
        if proc.returncode == 0:
            run_hook(
                "hook_post_tool_use.py",
                {
                    "session_id": self.sid,
                    "hook_event_name": "PostToolUse",
                    "tool_name": "Bash",
                    "tool_use_id": tool_use_id,
                    "tool_input": {"command": command},
                    "tool_response": {"stdout": proc.stdout, "stderr": proc.stderr, "exitCode": 0},
                },
                env_extra=self.base_env,
            )
        else:
            run_hook(
                "hook_post_tool_use_failure.py",
                {
                    "session_id": self.sid,
                    "hook_event_name": "PostToolUseFailure",
                    "tool_name": "Bash",
                    "tool_use_id": tool_use_id,
                    "tool_input": {"command": command},
                    "tool_response": {"error": f"exit {proc.returncode}", "stderr": proc.stderr},
                },
                env_extra=self.base_env,
            )
        return "ran", proc.returncode, proc.stdout, proc.stderr

    def _exercise_full_workflow(self, shell_bin: str) -> None:
        self._session_start("startup")
        (self.tmpdir / "mods").mkdir(exist_ok=True)
        (self.tmpdir / "backup").mkdir(exist_ok=True)
        sample_jar = self.tmpdir / "mods" / "treefeller-2.1.jar"
        sample_jar.write_text("jar-bytes", encoding="utf-8")

        tricky = """a b 'sq' "dq" $HOME `id` $(whoami) *?[x]{1,2}"""
        status, rc, out, err = self._run_claude_bash_turn(
            shell_bin,
            f"clvar set TRICKY {shlex.quote(tricky)}",
        )
        self.assertEqual((status, rc), ("ran", 0), err)
        self.assertIn("unverified", out)

        # Blocked before verify
        status, _, _, reason = self._run_claude_bash_turn(
            shell_bin,
            'set -euo pipefail\nprintf "%s" "${TRICKY:?TRICKY unset}"',
        )
        self.assertEqual(status, "denied")
        self.assertIn("NOT been verified", reason)

        # Verify
        status, rc, out, err = self._run_claude_bash_turn(shell_bin, "clvar verify TRICKY")
        self.assertEqual((status, rc), ("ran", 0), err)
        self.assertIn("VERIFIED TRICKY", out)

        # Use with strict failsafe -> exact byte-for-byte preservation
        status, rc, out, err = self._run_claude_bash_turn(
            shell_bin,
            'set -euo pipefail\nprintf "%s" "${TRICKY:?TRICKY unset}"',
        )
        self.assertEqual((status, rc), ("ran", 0), err)
        self.assertEqual(out, tricky)

        # Runtime defense-in-depth inside clvar set-cmd
        status, rc, _, err = self._run_claude_bash_turn(shell_bin, "clvar set BAD_FLAG '-i'")
        self.assertEqual((status, rc), ("ran", 0), err)
        status, rc, _, err = self._run_claude_bash_turn(shell_bin, "clvar verify BAD_FLAG")
        self.assertEqual((status, rc), ("ran", 0), err)
        status, rc, _, err = self._run_claude_bash_turn(
            shell_bin,
            'set -euo pipefail\nclvar set-cmd OUT -- sed "${BAD_FLAG:?}" "s/a/b/" mods/treefeller-2.1.jar',
        )
        self.assertEqual(status, "ran")
        self.assertNotEqual(rc, 0)
        self.assertIn("not allowed", err)

        # Re-setting invalidates verification
        status, rc, _, err = self._run_claude_bash_turn(shell_bin, "clvar set TRICKY 'new-val'")
        self.assertEqual((status, rc), ("ran", 0), err)
        status, _, _, reason = self._run_claude_bash_turn(
            shell_bin,
            'set -euo pipefail\nprintf "%s" "${TRICKY:?}"',
        )
        self.assertEqual(status, "denied")
        self.assertIn("NOT been verified", reason)

        # Glob -> failed verify -> real verify -> derived set-cmd -> verify -> copy
        status, rc, _, err = self._run_claude_bash_turn(
            shell_bin,
            "clvar set-glob --single MOD_JAR -- 'mods/treefeller-*.jar'",
        )
        self.assertEqual((status, rc), ("ran", 0), err)

        status, rc, _, _ = self._run_claude_bash_turn(shell_bin, "clvar verify --expect 'wrong' MOD_JAR")
        self.assertEqual(status, "ran")
        self.assertNotEqual(rc, 0)
        status, _, _, _ = self._run_claude_bash_turn(shell_bin, 'set -euo pipefail\nls "${MOD_JAR:?}"')
        self.assertEqual(status, "denied")

        status, rc, out, err = self._run_claude_bash_turn(
            shell_bin,
            "clvar verify --file-exists --not-root MOD_JAR",
        )
        self.assertEqual((status, rc), ("ran", 0), err)
        self.assertIn("mods/treefeller-2.1.jar", out)

        status, rc, _, err = self._run_claude_bash_turn(
            shell_bin,
            'set -euo pipefail\nclvar set-cmd --single-line JAR_NAME -- basename "${MOD_JAR:?MOD_JAR unset}"',
        )
        self.assertEqual((status, rc), ("ran", 0), err)
        status, rc, _, err = self._run_claude_bash_turn(
            shell_bin,
            "clvar verify --expect 'treefeller-2.1.jar' JAR_NAME",
        )
        self.assertEqual((status, rc), ("ran", 0), err)

        status, rc, _, err = self._run_claude_bash_turn(
            shell_bin,
            'set -euo pipefail\ntest -f "${MOD_JAR:?}"\ncp -- "${MOD_JAR:?}" "./backup/${JAR_NAME:?}"',
        )
        self.assertEqual((status, rc), ("ran", 0), err)
        self.assertEqual((self.tmpdir / "backup" / "treefeller-2.1.jar").read_text(), "jar-bytes")

        # Inherited secret env var with --redact
        secret = "sk-super-secret-token-9876543210"
        status, _, _, _ = self._run_claude_bash_turn(
            shell_bin,
            'set -euo pipefail\nprintf "%s" "${MY_SECRET:?}"',
            extra_env={"MY_SECRET": secret},
        )
        self.assertEqual(status, "denied")

        status, rc, out, err = self._run_claude_bash_turn(
            shell_bin,
            "clvar verify --redact MY_SECRET",
            extra_env={"MY_SECRET": secret},
        )
        self.assertEqual((status, rc), ("ran", 0), err)
        self.assertNotIn(secret, out)
        self.assertIn("(redacted)", out)

        status, rc, out, err = self._run_claude_bash_turn(
            shell_bin,
            'set -euo pipefail\nprintf "%s" "${MY_SECRET:?}"',
            extra_env={"MY_SECRET": secret},
        )
        self.assertEqual((status, rc), ("ran", 0), err)
        self.assertEqual(out, secret)

        # Unset revokes verification
        status, rc, _, err = self._run_claude_bash_turn(shell_bin, "clvar unset MOD_JAR")
        self.assertEqual((status, rc), ("ran", 0), err)
        status, _, _, _ = self._run_claude_bash_turn(shell_bin, 'set -euo pipefail\nls "${MOD_JAR:?}"')
        self.assertEqual(status, "denied")

        # Resume preserves; clear resets
        self._session_start("resume")
        status, rc, out, err = self._run_claude_bash_turn(
            shell_bin,
            'set -euo pipefail\nprintf "%s" "${JAR_NAME:?}"',
        )
        self.assertEqual((status, rc), ("ran", 0), err)
        self.assertEqual(out, "treefeller-2.1.jar")

        self._session_start("clear")
        status, _, _, _ = self._run_claude_bash_turn(
            shell_bin,
            'set -euo pipefail\nprintf "%s" "${JAR_NAME:?}"',
        )
        self.assertEqual(status, "denied")

    def test_e2e_bash(self) -> None:
        self._exercise_full_workflow("bash")

    def test_e2e_zsh(self) -> None:
        if shutil.which("zsh"):
            self._exercise_full_workflow("zsh")

    def test_rtk_coexistence(self) -> None:
        if not shutil.which("rtk"):
            return
        self._session_start("startup")
        rc1, out1, _ = run_hook(
            "hook_pre_tool_use.py",
            {"session_id": self.sid, "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "git status"}},
            env_extra=self.base_env,
        )
        self.assertEqual((rc1, out1.strip()), (0, ""))

        p = subprocess.run(
            ["rtk", "hook", "claude"],
            input=json.dumps({"session_id": self.sid, "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "git status"}}),
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(p.returncode, 0)
        self.assertIn("rtk git status", p.stdout)

        dec, _ = pre_hook_decision('set -euo pipefail; git diff "${TAG:?}"', self.sid, env_extra=self.base_env)
        self.assertEqual(dec, "deny")


class TestInstallerAndUninstaller(unittest.TestCase):
    def setUp(self) -> None:
        self.fake_home = Path(tempfile.mkdtemp(prefix="pie-shell-guards-home-"))
        self.claude_dir = self.fake_home / ".claude"
        self.claude_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        shutil.rmtree(self.fake_home, ignore_errors=True)

    def test_install_idempotent_and_uninstall_preserves_existing(self) -> None:
        settings = self.claude_dir / "settings.json"
        claude_md = self.claude_dir / "CLAUDE.md"
        settings.write_text(
            json.dumps(
                {
                    "model": "sonnet",
                    "hooks": {
                        "PreToolUse": [
                            {"matcher": "Bash", "hooks": [{"type": "command", "command": "rtk hook claude"}]}
                        ]
                    },
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        claude_md.write_text("@RTK.md\n\n# Existing Policy\n- Keep me.\n", encoding="utf-8")

        env = os.environ.copy()
        env["HOME"] = str(self.fake_home)
        env.pop("CLAUDE_CONFIG_DIR", None)

        # Install twice (idempotency check)
        for _ in range(2):
            p = subprocess.run(["bash", str(REPO_ROOT / "install.sh")], env=env, text=True, capture_output=True)
            self.assertEqual(p.returncode, 0, p.stderr)

        data = json.loads(settings.read_text(encoding="utf-8"))
        self.assertEqual(data["model"], "sonnet")
        pre_cmds = [h["command"] for e in data["hooks"]["PreToolUse"] for h in e["hooks"]]
        self.assertEqual(pre_cmds.count("rtk hook claude"), 1)
        self.assertEqual(sum("hook_pre_tool_use.py" in c for c in pre_cmds), 1)
        self.assertEqual(len(data["hooks"]["SessionStart"][0]["hooks"]), 1)
        self.assertEqual(len(data["hooks"]["PostToolUse"][0]["hooks"]), 1)
        self.assertEqual(len(data["hooks"]["PostToolUseFailure"][0]["hooks"]), 1)

        md_text = claude_md.read_text(encoding="utf-8")
        self.assertIn("# Existing Policy", md_text)
        self.assertEqual(md_text.count("<!-- >>> pie-shell-guards >>> -->"), 1)
        self.assertTrue((self.fake_home / ".local" / "bin" / "clvar").is_symlink())
        self.assertTrue((self.claude_dir / "hooks" / "shell-var-guard").is_symlink())

        # Verify installed clvar works through symlink
        p_help = subprocess.run(
            [str(self.fake_home / ".local" / "bin" / "clvar"), "--help"],
            env=env,
            text=True,
            capture_output=True,
        )
        self.assertEqual(p_help.returncode, 0, p_help.stderr)
        self.assertIn("Usage: clvar", p_help.stdout)

        # Uninstall cleanly restores settings & CLAUDE.md while preserving rtk & Existing Policy
        p_un = subprocess.run(["bash", str(REPO_ROOT / "uninstall.sh")], env=env, text=True, capture_output=True)
        self.assertEqual(p_un.returncode, 0, p_un.stderr)

        data_after = json.loads(settings.read_text(encoding="utf-8"))
        pre_after = [h["command"] for e in data_after["hooks"]["PreToolUse"] for h in e["hooks"]]
        self.assertEqual(pre_after, ["rtk hook claude"])
        self.assertNotIn("SessionStart", data_after["hooks"])
        self.assertNotIn("PostToolUse", data_after["hooks"])
        self.assertNotIn("PostToolUseFailure", data_after["hooks"])

        md_after = claude_md.read_text(encoding="utf-8")
        self.assertIn("# Existing Policy", md_after)
        self.assertNotIn("pie-shell-guards", md_after)
        self.assertFalse((self.fake_home / ".local" / "bin" / "clvar").exists())
        self.assertFalse((self.claude_dir / "hooks" / "shell-var-guard").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)

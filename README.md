# pie-shell-guards

Deterministic Claude Code hooks, session variable helper (`clvar`), and `CLAUDE.md` policy enforcing that **every shell command involving variables, assignments, command substitutions (`$()`, backticks), or shell expansions** is broken into simple, inspectable, sequential steps with strict failsafes:

1. **Set** the variable first (separate `Bash` tool call, no side effects)
2. **Verify** it has the intended value (separate `Bash` tool call, unambiguous inspection)
3. **Use** it with strict failsafes (`set -euo pipefail`, double-quoted `"${VAR:?...}"`, single simple statement) in a separate `Bash` tool call

Plain commands with **no** shell variables or expansions (`git status`, `find . -name '*.jar' | sort`, `awk '{print $1}'`, `jq -r '.foo'`, single-quoted heredocs `<<'EOF'`, etc.) pass through completely untouched with zero interference with other hooks (such as `rtk hook claude`).

## Why

In Claude Code, each `Bash` tool call runs in a fresh shell process, and complex inline commands like:

```bash
rm -rf "$(find ./tmp -name 'build-*' | head -n 1)"
DIR=$(pwd); rm -rf "$DIR/old/"*
for f in *.log; do mv "$f" "${f%.log}.bak"; done
```

hide resolved values until *after* destructive actions run, combine assignment and execution in one opaque call, and silently degrade when variables are unset, empty, or contain whitespace/newlines.

`pie-shell-guards` solves both enforcement and persistence cleanly:
- **`SessionStart` hook** writes an idempotent loader block into `$CLAUDE_ENV_FILE` so session variables persist cleanly across isolated `Bash` calls (compatible with both `bash` and `zsh`).
- **`clvar` CLI** provides simple, atomic Step 1 (`set`, `set-cmd`, `set-glob`) and Step 2 (`verify`) primitives with built-in safety assertions and `--redact` for secrets.
- **`PreToolUse` (`Bash`) hook** parses every shell command with a zero-dependency POSIX/Bash/Zsh lexer + structural analyzer (no brittle regexes) and blocks violations with actionable fix instructions.
- **`PostToolUse` & `PostToolUseFailure` (`Bash`) hooks** promote verification receipts *only* when a standalone `clvar verify` actually succeeds (exit `0`), and invalidate verification automatically whenever a variable is re-set or unset.

## Install

```bash
git clone https://github.com/4pii4/pie-shell-guards.git ~/src/pie-shell-guards
cd ~/src/pie-shell-guards
./install.sh          # symlinks hooks to this repo (or use ./install.sh --copy)
```

`install.sh` is idempotent and automatically creates timestamped backups before updating:
- `~/.claude/hooks/shell-var-guard` (symlinked or copied)
- `~/.local/bin/clvar`
- `~/.claude/settings.json` (merges `SessionStart`, `PreToolUse`, `PostToolUse`, `PostToolUseFailure` without clobbering existing hooks like `rtk hook claude`)
- `~/.claude/CLAUDE.md` (inserts/updates the policy inside `<!-- >>> pie-shell-guards >>> -->` markers)

Start or resume a Claude Code session so `SessionStart` initializes `$CLAUDE_ENV_FILE`.

### Uninstall

```bash
./uninstall.sh
```

## Workflow Example

Instead of:

```bash
cp "$(ls -t crash-reports/*.txt | head -n1)" "backup/crash-$(date +%F).txt"
```

Claude runs simple, independently inspectable sequential steps:

```bash
# Call 1 (Step 1 — Set from quoted glob)
clvar set-glob --single CRASH_FILE -- 'crash-reports/*.txt'

# Call 2 (Step 1 — Set from simple read-only command)
clvar set-cmd --single-line TODAY -- date +%F

# Call 3 (Step 2 — Verify both before use)
clvar verify --file-exists --not-root CRASH_FILE
clvar verify --regex '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' TODAY

# Call 4 (Step 3 — Use with strict failsafe in a single simple statement)
set -euo pipefail
test -f "${CRASH_FILE:?CRASH_FILE is unset or empty}"
cp -- "${CRASH_FILE:?CRASH_FILE is unset or empty}" "./backup/crash-${TODAY:?TODAY is unset or empty}.txt"
```

For secrets already present in the environment:

```bash
# Step 2 — Verify presence/length/fingerprint without printing the raw token
clvar verify --redact GITHUB_TOKEN

# Step 3 — Use with strict failsafe
set -euo pipefail
curl -fsSL -H "Authorization: Bearer ${GITHUB_TOKEN:?GITHUB_TOKEN is unset or empty}" 'https://api.github.com/user'
```

## What Is Blocked vs Allowed

**Blocked when violating the 3-step / strict-failsafe rules:**
- Command substitutions `$(...)` and backticks `` `...` ``
- Process substitutions `<(...)`, `>(...)`, `=(...)`
- Arithmetic expansions/commands `$((...))`, `((...))`, `$[...]`, `let`
- Raw shell assignments (`VAR=val`, `VAR=val cmd`, `ARR=(...)`, `env K=V cmd`, `export`, `declare`, `local`, `typeset`, `readonly`, `read`, `mapfile`, `printf -v`, `set --`, `for VAR in ...`)
- Unquoted globs (`*`, `?`, `[...]`, extglobs), brace expansions (`{a,b}`, `{1..N}`), and tilde expansions (`~`)
- Unquoted heredocs (`<<EOF`) containing shell expansions
- Nested shell invocations (`sh`/`bash`/`zsh -c`, `eval`, `trap`, `source`/`.`, `env -S`, piping into `sh`/`bash`, `find -exec sh -c`, `xargs bash -c`) containing variables or expansions
- Unverified variables, bare `$VAR`, unquoted `${VAR:?}`, non-strict `${VAR}` / `${VAR:-default}` / `${VAR%pat}`, missing `set -euo pipefail`, disabling strict options (`set +u`/`set +e`), pipelines/chaining/loops/subshells/`||` with variables, or chaining `clvar` steps
- Direct shell tampering with internal guard state files

**Allowed untouched:**
- Static commands with no shell variables or expansions (`git status`, `git log HEAD~3..HEAD`, `find . -name '*.jar' | sort`, `awk '{print $1}'`, `jq -r '.items[]'`, `dd if=a of=b`, `make CC=gcc`, ANSI-C `$'...'`, quoted heredocs `<<'EOF'`, comments)

## Repository Layout

```text
pie-shell-guards/
├── CLAUDE.md                        # Policy section installed into ~/.claude/CLAUDE.md
├── install.sh                       # Idempotent installer (symlink or --copy)
├── uninstall.sh                     # Clean uninstaller
├── hooks/shell-var-guard/
│   ├── shell_analyzer.py            # Zero-dependency POSIX/Bash/Zsh lexer & AST analyzer
│   ├── state_store.py               # Atomic session state store (flock + 0600/0700 perms)
│   ├── hook_session_start.py        # SessionStart hook (CLAUDE_ENV_FILE auto-sourcing)
│   ├── hook_pre_tool_use.py         # PreToolUse (Bash) deterministic policy gate
│   ├── hook_post_tool_use.py        # PostToolUse (Bash) verification receipt promoter
│   ├── hook_post_tool_use_failure.py# PostToolUseFailure (Bash) receipt cleanup
│   └── bin/clvar                    # Session variable CLI helper
└── tests/
    └── test_suite.py                # Unit, adversarial, bash/zsh E2E, and install/uninstall tests
```

## Testing

```bash
python3 tests/test_suite.py
```

Zero external Python dependencies (stdlib Python 3 only). Validated with unit tests, adversarial bypass tests, full `bash` and `zsh` end-to-end flows, installer/uninstaller tests, and a 44,479-unique-command replay across 1,300 real Claude Code sessions (0 crashes, 0 lexer bugs vs `bash -n`, 0 false negatives, ~0.4 ms in-process / ~48 ms subprocess latency).

## License

MIT

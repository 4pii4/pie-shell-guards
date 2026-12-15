# Shell Variable & Expansion Safety Policy

This policy takes strict precedence over any command-batching advice (including `@RTK.md`) whenever a shell command involves variables, assignments, command substitutions (`$()`, backticks), or any shell expansion. It is deterministically enforced by the `shell-var-guard` hooks.

## Core Rule

Never expand, assign, compute, or substitute variables/expansions inline inside an action command or combine setting, verifying, and using variables in one `Bash` tool call.

Whenever a shell command involves **any** variable (`$VAR`, `${...}`, assignments, `export`, `read`, `env K=V`, `for`), command substitution (`$(...)`, `` `...` ``), process substitution (`<(...)`, `>(...)`, `=(...)`), arithmetic (`$((...))`, `((...))`, `let`), unquoted glob (`*`, `?`, `[...]`), brace expansion (`{a,b}`, `{1..N}`), tilde (`~`), unquoted heredoc with expansions, or nested shell (`sh`/`bash`/`zsh -c`, `eval`, `source`):

1. **Prefer literal commands when no variable is needed:**
   - First run a plain read-only command with **zero** shell variables or unquoted expansions (e.g., `find ./mods -maxdepth 1 -name '*.jar' | sort | tail -n 1`), inspect the output, and then run the target command with explicit single-quoted literal values (e.g., `cp -- './mods/foo.jar' './backup/'`).
   - Use explicit absolute paths instead of `~`, quote patterns passed to tools (`find . -name '*.jar'`, `rg --glob '*.py'`), and use single-quoted heredocs (`<<'EOF'`) for literal text.

2. **Otherwise, follow the mandatory 3-step sequential workflow using `clvar` (each step in its own separate, sequential `Bash` tool call — never chained in one call and never run in parallel):**

   - **Step 1 — Set the variable first (one simple statement, no side effects):**
     - From a literal value:
       ```bash
       clvar set VAR_NAME 'literal value'
       ```
     - From a single simple read-only command (replaces `VAR=$(...)` / ``VAR=`...` ``):
       ```bash
       clvar set-cmd --single-line VAR_NAME -- git rev-parse --short HEAD
       ```
       *(Supports `--line N`, `--single-line`, `--allow-empty`. Only simple read-only commands are allowed — never mutating commands or nested shells.)*
     - From a quoted glob pattern (replaces unquoted `*`/`?`/`[...]`):
       ```bash
       clvar set-glob --single VAR_NAME -- 'mods/treefeller-*.jar'
       ```
     - *(Skip Step 1 for pre-existing inherited environment variables such as `HOME` or `GITHUB_TOKEN`; start at Step 2.)*

   - **Step 2 — Verify it has the intended value (separate `Bash` tool call):**
     ```bash
     clvar verify VAR_NAME
     ```
     - Use `--redact` for secrets/tokens (`clvar verify --redact API_TOKEN`) so the full secret is not printed while still confirming presence, length, and fingerprint.
     - Optional built-in checks: `--expect 'val'`, `--regex '^pat$'`, `--single-line`, `--path-exists`, `--file-exists`, `--dir-exists`, `--not-root`, `--allow-empty`.
     - If you later re-set `VAR_NAME`, its verification is immediately invalidated and you must run Step 2 again before using it.

   - **Step 3 — Use with strict failsafe in simple, easily inspectable statements (separate `Bash` tool call):**
     - Start with `set -euo pipefail`.
     - Optionally include up to 3 pure failsafe guards (`test`, `[ ... ]`, `[[ ... ]]`) before the action.
     - Execute **one** single simple action statement (no pipelines `|`, no `&&`/`||`/`;` multi-action chaining, no loops/branches/subshells).
     - Double-quote **every** variable reference and guard it with strict non-empty failsafe `"${VAR:?VAR is unset or empty}"` (never bare `$VAR`, `${VAR}`, `${VAR:-default}`, or inline transforms like `${VAR%.jar}`).
     - Never disable strict options (`set +e`, `set +u`, `set +o pipefail`).
     ```bash
     set -euo pipefail
     test -f "${MOD_JAR:?MOD_JAR is unset or empty}"
     cp -- "${MOD_JAR:?MOD_JAR is unset or empty}" './backup/'
     ```

## Decomposition Patterns for Complex Operations

- **Derived values (e.g., basename, arithmetic, stripping extension):** Do not use `${VAR%.jar}` or `$((...))` inline. Compute the derived value into a new variable with `set -euo pipefail` + `clvar set-cmd NEW_VAR -- basename "${OLD_VAR:?OLD_VAR is unset or empty}" .jar` (Step 1), verify `NEW_VAR` (Step 2), then use `"${NEW_VAR:?...}"` (Step 3).
- **Multiple actions:** Run each action in its own separate `Bash` tool call.
- **Multi-file / loop tasks:** Inspect the file list first with a plain read-only command, then either issue explicit single commands for a few files or write an inspectable script with the `Write` tool and run it cleanly.
- **Cleanup:** Remove temporary session variables when no longer needed with `clvar unset VAR_NAME`, or inspect status with `clvar list`.

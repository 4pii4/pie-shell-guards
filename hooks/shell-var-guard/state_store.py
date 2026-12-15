#!/usr/bin/env python3
"""Session-scoped state and env-file persistence for shell-var-guard."""

from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import tempfile
import time
from typing import Any, Dict, Iterator, List, Optional


GUARD_ROOT = Path(__file__).resolve().parent
SAFE_SESSION_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def get_state_root() -> Path:
    override = os.environ.get("CLAUDE_VAR_GUARD_STATE_ROOT", "").strip()
    if override:
        return Path(override)
    return Path.home() / ".claude" / "shell-var-guard-state"


def sha256_str(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="surrogateescape")).hexdigest()


def sanitize_session_id(session_id: str) -> str:
    sid = (session_id or "").strip()
    if sid and SAFE_SESSION_RE.match(sid) and ".." not in sid:
        return sid
    if not sid:
        return "default"
    return "sid-" + hashlib.sha256(sid.encode("utf-8", errors="replace")).hexdigest()[:32]


def get_session_dir(session_id: str, create: bool = True) -> Path:
    sid = sanitize_session_id(session_id)
    state_root = get_state_root()
    sdir = state_root / sid
    if create:
        state_root.mkdir(parents=True, exist_ok=True)
        os.chmod(state_root, 0o700)
        sdir.mkdir(parents=True, exist_ok=True)
        os.chmod(sdir, 0o700)
    return sdir


def get_vars_env_path(session_id: str, create: bool = True) -> Path:
    return get_session_dir(session_id, create=create) / "vars.env"


def _atomic_write_text(path: Path, content: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _read_json(path: Path, default: Dict[str, Any]) -> Dict[str, Any]:
    if not path.exists():
        return json.loads(json.dumps(default))
    try:
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return json.loads(json.dumps(default))


def _default_state(session_id: str) -> Dict[str, Any]:
    return {
        "session_id": sanitize_session_id(session_id),
        "session_env_initialized": False,
        "session_vars": {},
        "verified": {},
    }


@contextmanager
def session_lock(session_id: str) -> Iterator[Path]:
    sdir = get_session_dir(session_id, create=True)
    lock_path = sdir / ".lock"
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield sdir
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _render_vars_env(values: Dict[str, str]) -> str:
    lines = [
        "# Managed by claude shell-var-guard (clvar). Do not edit manually.",
    ]
    for name in sorted(values.keys()):
        val = values[name]
        lines.append(f"export {name}={shlex.quote(val)}")
    lines.append("")
    return "\n".join(lines)


def init_session(session_id: str, reset: bool = False) -> Path:
    """Initialize (or optionally reset) a session's state directory and vars.env."""
    with session_lock(session_id) as sdir:
        state_path = sdir / "state.json"
        values_path = sdir / "vars_values.json"
        env_path = sdir / "vars.env"
        pending_path = sdir / "pending_verify.json"

        if reset:
            state = _default_state(session_id)
            state["session_env_initialized"] = True
            _atomic_write_text(state_path, json.dumps(state, indent=2) + "\n")
            _atomic_write_text(values_path, "{}\n")
            _atomic_write_text(env_path, _render_vars_env({}))
            try:
                pending_path.unlink()
            except FileNotFoundError:
                pass
            return env_path

        state = _read_json(state_path, _default_state(session_id))
        state["session_env_initialized"] = True
        state.setdefault("session_vars", {})
        state.setdefault("verified", {})
        _atomic_write_text(state_path, json.dumps(state, indent=2) + "\n")

        if not values_path.exists():
            _atomic_write_text(values_path, "{}\n")
        if not env_path.exists():
            values = _read_json(values_path, {})
            _atomic_write_text(env_path, _render_vars_env(values))
        return env_path


def load_state(session_id: str) -> Dict[str, Any]:
    sdir = get_session_dir(session_id, create=False)
    state_path = sdir / "state.json"
    if not state_path.exists():
        return _default_state(session_id)
    with session_lock(session_id):
        state = _read_json(state_path, _default_state(session_id))
        state.setdefault("session_vars", {})
        state.setdefault("verified", {})
        return state


def load_session_values(session_id: str) -> Dict[str, str]:
    sdir = get_session_dir(session_id, create=False)
    values_path = sdir / "vars_values.json"
    if not values_path.exists():
        return {}
    with session_lock(session_id):
        data = _read_json(values_path, {})
        return {k: str(v) for k, v in data.items()}


def set_session_var(
    session_id: str,
    name: str,
    value: str,
    allow_empty: bool = False,
) -> Dict[str, Any]:
    """Persist a session variable, regenerate vars.env, and invalidate verification."""
    digest = sha256_str(value)
    now = time.time()
    with session_lock(session_id) as sdir:
        state_path = sdir / "state.json"
        values_path = sdir / "vars_values.json"
        env_path = sdir / "vars.env"

        values = _read_json(values_path, {})
        values[name] = value
        _atomic_write_text(values_path, json.dumps(values, indent=2) + "\n")
        _atomic_write_text(env_path, _render_vars_env(values))

        state = _read_json(state_path, _default_state(session_id))
        state.setdefault("session_vars", {})
        state.setdefault("verified", {})
        entry = {
            "sha256": digest,
            "allow_empty": bool(allow_empty),
            "bytes": len(value.encode("utf-8", errors="surrogateescape")),
            "lines": value.count("\n") + (1 if value else 0),
            "set_at": now,
        }
        state["session_vars"][name] = entry
        # Setting/modifying a variable ALWAYS requires a fresh verification step
        state["verified"].pop(name, None)
        _atomic_write_text(state_path, json.dumps(state, indent=2) + "\n")
        return entry


def unset_session_vars(session_id: str, names: List[str]) -> List[str]:
    removed: List[str] = []
    with session_lock(session_id) as sdir:
        state_path = sdir / "state.json"
        values_path = sdir / "vars_values.json"
        env_path = sdir / "vars.env"

        values = _read_json(values_path, {})
        state = _read_json(state_path, _default_state(session_id))
        state.setdefault("session_vars", {})
        state.setdefault("verified", {})

        for name in names:
            existed = False
            if name in values:
                del values[name]
                existed = True
            if name in state["session_vars"]:
                del state["session_vars"][name]
                existed = True
            if name in state["verified"]:
                del state["verified"][name]
                existed = True
            if existed:
                removed.append(name)

        _atomic_write_text(values_path, json.dumps(values, indent=2) + "\n")
        _atomic_write_text(env_path, _render_vars_env(values))
        _atomic_write_text(state_path, json.dumps(state, indent=2) + "\n")
    return removed


def write_pending_verify(session_id: str, entries: Dict[str, Dict[str, Any]]) -> None:
    """Write a pending verification receipt created by a succeeding `clvar verify`."""
    payload = {
        "created_at": time.time(),
        "entries": entries,
    }
    with session_lock(session_id) as sdir:
        pending_path = sdir / "pending_verify.json"
        _atomic_write_text(pending_path, json.dumps(payload, indent=2) + "\n")


def clear_pending_verify(session_id: str) -> None:
    sdir = get_session_dir(session_id, create=False)
    pending_path = sdir / "pending_verify.json"
    if not pending_path.exists():
        return
    with session_lock(session_id):
        try:
            pending_path.unlink()
        except FileNotFoundError:
            pass


def promote_pending_verify(
    session_id: str,
    expected_names: List[str],
    tool_use_id: str = "",
) -> List[str]:
    """Promote pending_verify entries into state['verified'] after PostToolUse confirms success."""
    promoted: List[str] = []
    with session_lock(session_id) as sdir:
        pending_path = sdir / "pending_verify.json"
        state_path = sdir / "state.json"
        if not pending_path.exists():
            return promoted
        pending = _read_json(pending_path, {})
        entries = pending.get("entries")
        try:
            pending_path.unlink()
        except FileNotFoundError:
            pass

        if not isinstance(entries, dict):
            return promoted

        state = _read_json(state_path, _default_state(session_id))
        state.setdefault("session_vars", {})
        state.setdefault("verified", {})
        now = time.time()

        expected_set = set(expected_names)
        for name, rec in entries.items():
            if name not in expected_set or not isinstance(rec, dict):
                continue
            # If it's a session var, confirm hash still matches current session_vars entry
            sv = state["session_vars"].get(name)
            if sv is not None and sv.get("sha256") != rec.get("sha256"):
                continue
            state["verified"][name] = {
                "sha256": rec.get("sha256", ""),
                "source": rec.get("source", "inherited-env"),
                "allow_empty": bool(rec.get("allow_empty", False)),
                "redacted": bool(rec.get("redacted", False)),
                "verified_at": now,
                "tool_use_id": tool_use_id,
            }
            promoted.append(name)

        _atomic_write_text(state_path, json.dumps(state, indent=2) + "\n")
    return promoted


def is_var_currently_verified(
    session_id: str,
    name: str,
    state: Optional[Dict[str, Any]] = None,
) -> tuple[bool, bool, str]:
    """Check whether `name` is currently verified for this session.

    Returns (is_verified, allow_empty, reason_if_not_verified).
    """
    st = state if state is not None else load_state(session_id)
    verified = st.get("verified", {})
    session_vars = st.get("session_vars", {})

    vrec = verified.get(name)
    if not isinstance(vrec, dict):
        if name in session_vars:
            return False, False, f"variable '{name}' was set but has NOT been verified yet (run: clvar verify {name})"
        return False, False, f"variable '{name}' has NOT been verified in this session (run: clvar verify {name})"

    sv = session_vars.get(name)
    if isinstance(sv, dict) and sv.get("sha256") != vrec.get("sha256"):
        return False, False, f"variable '{name}' was modified since its last verification (re-run: clvar verify {name})"

    return True, bool(vrec.get("allow_empty", False)), ""


def cleanup_stale_sessions(max_age_days: int = 14) -> None:
    state_root = get_state_root()
    if not state_root.exists():
        return
    cutoff = time.time() - (max_age_days * 86400)
    try:
        for child in state_root.iterdir():
            if not child.is_dir():
                continue
            try:
                mtime = child.stat().st_mtime
                state_file = child / "state.json"
                if state_file.exists():
                    mtime = max(mtime, state_file.stat().st_mtime)
                if mtime < cutoff:
                    shutil.rmtree(child, ignore_errors=True)
            except OSError:
                continue
    except OSError:
        pass

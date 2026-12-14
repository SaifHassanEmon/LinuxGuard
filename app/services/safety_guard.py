"""Safety guardrails protecting personal/system Linux accounts and host paths."""

from __future__ import annotations

import grp
import os
import pwd
import re
from pathlib import Path

from flask import current_app, has_app_context

from app.config import Config

LINUX_NAME_PATTERN = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
OCTAL_MODE_PATTERN = re.compile(r"^0?[0-7]{3}$")


class SafetyViolationError(ValueError):
    """Raised when an operation violates Linux account or sandbox safety rules."""


def _cfg(key: str, default):
    if has_app_context() and key in current_app.config:
        return current_app.config[key]
    return getattr(Config, key, default)


def _current_os_username() -> str | None:
    try:
        return pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        return None


def ensure_non_root_process() -> None:
    """Ensure the Flask application is not running as the Linux root user."""
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        raise SafetyViolationError(
            "UAPMS must not run as root. Run the app as a normal WSL user."
        )


def _validate_identifier(
    name: str,
    *,
    kind: str,
    prefix: str,
    protected: frozenset[str],
    min_id: int,
    existing_id: int | None,
) -> str:
    if not isinstance(name, str):
        raise SafetyViolationError(f"{kind} must be a string.")

    cleaned = name.strip()
    if not LINUX_NAME_PATTERN.fullmatch(cleaned):
        raise SafetyViolationError(
            f"Invalid Linux {kind} '{name}'. Must match ^[a-z_][a-z0-9_-]{{0,31}}$."
        )

    current_user = _current_os_username()
    if cleaned in protected or (current_user and cleaned == current_user):
        raise SafetyViolationError(
            f"Operation blocked: '{cleaned}' is a protected system or personal account."
        )

    if prefix and not cleaned.startswith(prefix):
        raise SafetyViolationError(
            f"Operation blocked: {kind} '{cleaned}' must start with dedicated test prefix '{prefix}'."
        )

    if existing_id is not None and existing_id < min_id:
        raise SafetyViolationError(
            f"Operation blocked: {kind} '{cleaned}' has ID {existing_id} below minimum {min_id}."
        )

    return cleaned


def validate_test_username(username: str) -> str:
    """Validate that a Linux username is a safe, dedicated test account."""
    prefix = _cfg("TEST_ACCOUNT_PREFIX", "uapms_")
    protected = frozenset(_cfg("PROTECTED_ACCOUNTS", Config.PROTECTED_ACCOUNTS))
    min_uid = int(_cfg("MIN_MANAGED_UID", 1000))

    existing_uid: int | None = None
    try:
        existing_uid = pwd.getpwnam(username.strip()).pw_uid
    except (KeyError, AttributeError):
        existing_uid = None

    return _validate_identifier(
        username,
        kind="username",
        prefix=prefix,
        protected=protected,
        min_id=min_uid,
        existing_id=existing_uid,
    )


def validate_test_groupname(groupname: str) -> str:
    """Validate that a Linux group name is a safe, dedicated test group."""
    prefix = _cfg("TEST_ACCOUNT_PREFIX", "uapms_")
    protected = frozenset(_cfg("PROTECTED_ACCOUNTS", Config.PROTECTED_ACCOUNTS))
    min_gid = int(_cfg("MIN_MANAGED_GID", 1000))

    existing_gid: int | None = None
    try:
        existing_gid = grp.getgrnam(groupname.strip()).gr_gid
    except (KeyError, AttributeError):
        existing_gid = None

    return _validate_identifier(
        groupname,
        kind="group",
        prefix=prefix,
        protected=protected,
        min_id=min_gid,
        existing_id=existing_gid,
    )


def validate_shell(shell: str) -> str:
    """Validate that a requested login shell is in the configured allowlist."""
    allowed = tuple(_cfg("ALLOWED_SHELLS", Config.ALLOWED_SHELLS))
    cleaned = shell.strip() if isinstance(shell, str) else ""
    if cleaned not in allowed:
        raise SafetyViolationError(
            f"Shell '{shell}' is not permitted. Allowed shells: {', '.join(allowed)}"
        )
    return cleaned


def validate_sandbox_path(
    target_path: str | Path,
    *,
    sandbox_root: Path | None = None,
    must_exist: bool = True,
    allow_root: bool = False,
) -> Path:
    """Resolve and verify that a file or directory resides inside SANDBOX_ROOT."""
    root = Path(sandbox_root or _cfg("SANDBOX_ROOT", Config.SANDBOX_ROOT)).resolve()
    raw = Path(target_path)
    candidate = raw if raw.is_absolute() else (root / raw)

    # First resolve without strictness so out-of-sandbox paths are always blocked
    # as SafetyViolationError instead of probing host file existence.
    resolved = candidate.resolve(strict=False)

    if resolved == root:
        if allow_root:
            return resolved
        raise SafetyViolationError(
            "Modifying permissions on the sandbox root directory itself is blocked."
        )

    if not resolved.is_relative_to(root):
        raise SafetyViolationError(
            f"Path '{target_path}' escapes the allowed sandbox directory '{root}'."
        )

    if must_exist:
        resolved = candidate.resolve(strict=True)
        if not resolved.is_relative_to(root):
            raise SafetyViolationError(
                f"Path '{target_path}' escapes the allowed sandbox directory '{root}'."
            )

    return resolved


def validate_octal_mode(mode: str) -> str:
    """Validate a standard 3- or 4-digit octal permission mode (no setuid/setgid)."""
    cleaned = mode.strip() if isinstance(mode, str) else ""
    if not OCTAL_MODE_PATTERN.fullmatch(cleaned):
        raise SafetyViolationError(
            f"Invalid permission mode '{mode}'. Use standard octal modes like '644' or '0750'."
        )
    return cleaned.zfill(4)

"""Sandboxed file and directory permission (chmod/chown/chgrp) service."""

from __future__ import annotations

import grp
import os
import pwd
import sqlite3
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import current_app, has_app_context

from app.config import Config
from app.services.audit_service import log_audit_event
from app.services.linux_command import run_linux_command
from app.services.safety_guard import (
    SafetyViolationError,
    validate_octal_mode,
    validate_sandbox_path,
    validate_test_groupname,
    validate_test_username,
)


class PermissionManagementError(RuntimeError):
    """Raised when a sandbox file permission command fails."""


def _resolve_sandbox_root(sandbox_root: Path | None) -> Path:
    if sandbox_root is not None:
        return Path(sandbox_root).resolve()
    if has_app_context() and "SANDBOX_ROOT" in current_app.config:
        return Path(current_app.config["SANDBOX_ROOT"]).resolve()
    return Config.SANDBOX_ROOT.resolve()


def _owner_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def _group_name(gid: int) -> str:
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return str(gid)


def _describe_entry(path: Path, root: Path) -> dict[str, Any]:
    st = path.stat()
    rel = "." if path == root else path.relative_to(root).as_posix()
    octal_mode = oct(stat.S_IMODE(st.st_mode))[2:].zfill(4)
    return {
        "name": path.name if path != root else root.name,
        "relative_path": rel,
        "is_dir": stat.S_ISDIR(st.st_mode),
        "size": st.st_size,
        "octal_mode": octal_mode,
        "symbolic_mode": stat.filemode(st.st_mode),
        "owner": _owner_name(st.st_uid),
        "group": _group_name(st.st_gid),
        "modified_at": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
    }


def list_sandbox_entries(
    relative_dir: str = "", *, sandbox_root: Path | None = None
) -> list[dict[str, Any]]:
    """List files and directories inside the configured sandbox directory."""
    root = _resolve_sandbox_root(sandbox_root)
    root.mkdir(parents=True, exist_ok=True)

    target_dir = validate_sandbox_path(
        relative_dir or ".", sandbox_root=root, must_exist=True, allow_root=True
    )
    if not target_dir.is_dir():
        raise PermissionManagementError(f"'{relative_dir}' is not a directory.")

    entries: list[dict[str, Any]] = []
    for child in sorted(target_dir.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
        if child.name == ".gitkeep":
            continue
        if child.is_symlink():
            try:
                validate_sandbox_path(child, sandbox_root=root, must_exist=True)
            except SafetyViolationError:
                continue
        entries.append(_describe_entry(child, root))
    return entries


def create_sandbox_item(
    conn: sqlite3.Connection,
    *,
    actor_id: int | None,
    actor_username: str,
    relative_path: str,
    is_dir: bool = False,
    content: str = "",
    sandbox_root: Path | None = None,
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Create a file or subdirectory inside SANDBOX_ROOT for permission testing."""
    root = _resolve_sandbox_root(sandbox_root)
    root.mkdir(parents=True, exist_ok=True)

    try:
        resolved = validate_sandbox_path(
            relative_path, sandbox_root=root, must_exist=False, allow_root=False
        )
    except SafetyViolationError as exc:
        log_audit_event(
            conn,
            actor_id=actor_id,
            actor_username=actor_username,
            action="create_sandbox_item",
            target_type="sandbox_file",
            target_identifier=relative_path,
            status="blocked",
            details=str(exc),
            ip_address=ip_address,
        )
        raise

    if is_dir:
        resolved.mkdir(parents=True, exist_ok=True)
    else:
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_text(content, encoding="utf-8")

    entry = _describe_entry(resolved, root)
    log_audit_event(
        conn,
        actor_id=actor_id,
        actor_username=actor_username,
        action="create_sandbox_item",
        target_type="sandbox_file",
        target_identifier=entry["relative_path"],
        status="success",
        details=f"Created sandbox {'directory' if is_dir else 'file'} (mode={entry['octal_mode']}).",
        ip_address=ip_address,
    )
    return entry


def change_file_mode(
    conn: sqlite3.Connection,
    *,
    actor_id: int | None,
    actor_username: str,
    relative_path: str,
    mode: str,
    sandbox_root: Path | None = None,
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Run chmod with a validated octal mode on a file/dir inside SANDBOX_ROOT."""
    root = _resolve_sandbox_root(sandbox_root)
    try:
        resolved = validate_sandbox_path(
            relative_path, sandbox_root=root, must_exist=True, allow_root=False
        )
        safe_mode = validate_octal_mode(mode)
    except SafetyViolationError as exc:
        log_audit_event(
            conn,
            actor_id=actor_id,
            actor_username=actor_username,
            action="chmod_sandbox_file",
            target_type="sandbox_file",
            target_identifier=relative_path,
            status="blocked",
            details=str(exc),
            ip_address=ip_address,
        )
        raise

    previous = _describe_entry(resolved, root)
    res = run_linux_command("chmod", [safe_mode, str(resolved)], use_sudo=False)
    if not res.success and "operation not permitted" in res.stderr.lower():
        use_sudo_cfg = (
            bool(current_app.config.get("USE_SUDO", False))
            if has_app_context()
            else bool(Config.USE_SUDO)
        )
        if use_sudo_cfg:
            res = run_linux_command("chmod", [safe_mode, str(resolved)], use_sudo=True)
    if not res.success:
        log_audit_event(
            conn,
            actor_id=actor_id,
            actor_username=actor_username,
            action="chmod_sandbox_file",
            target_type="sandbox_file",
            target_identifier=previous["relative_path"],
            command_executed=res.command_display,
            status="failure",
            details=res.stderr or "chmod failed.",
            ip_address=ip_address,
        )
        raise PermissionManagementError(res.stderr or "chmod operation failed.")

    updated = _describe_entry(resolved, root)
    log_audit_event(
        conn,
        actor_id=actor_id,
        actor_username=actor_username,
        action="chmod_sandbox_file",
        target_type="sandbox_file",
        target_identifier=updated["relative_path"],
        command_executed=res.command_display,
        status="success",
        details=f"Changed mode from {previous['octal_mode']} to {updated['octal_mode']}.",
        ip_address=ip_address,
    )
    return updated


def change_file_owner(
    conn: sqlite3.Connection,
    *,
    actor_id: int | None,
    actor_username: str,
    relative_path: str,
    owner: str | None = None,
    group: str | None = None,
    sandbox_root: Path | None = None,
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Run chown/chgrp for a sandboxed path using validated test users/groups."""
    root = _resolve_sandbox_root(sandbox_root)
    if not owner and not group:
        raise ValueError("Specify at least one of owner or group.")

    try:
        resolved = validate_sandbox_path(
            relative_path, sandbox_root=root, must_exist=True, allow_root=False
        )
        safe_owner = validate_test_username(owner) if owner else None
        safe_group = validate_test_groupname(group) if group else None
    except SafetyViolationError as exc:
        log_audit_event(
            conn,
            actor_id=actor_id,
            actor_username=actor_username,
            action="chown_sandbox_file",
            target_type="sandbox_file",
            target_identifier=relative_path,
            status="blocked",
            details=str(exc),
            ip_address=ip_address,
        )
        raise

    previous = _describe_entry(resolved, root)
    if safe_owner and safe_group:
        binary, target_arg = "chown", f"{safe_owner}:{safe_group}"
    elif safe_owner:
        binary, target_arg = "chown", safe_owner
    else:
        binary, target_arg = "chgrp", safe_group  # type: ignore[assignment]

    res = run_linux_command(binary, [target_arg, str(resolved)])
    if not res.success:
        log_audit_event(
            conn,
            actor_id=actor_id,
            actor_username=actor_username,
            action="chown_sandbox_file",
            target_type="sandbox_file",
            target_identifier=previous["relative_path"],
            command_executed=res.command_display,
            status="failure",
            details=res.stderr or f"{binary} failed.",
            ip_address=ip_address,
        )
        raise PermissionManagementError(res.stderr or f"{binary} operation failed.")

    updated = _describe_entry(resolved, root)
    log_audit_event(
        conn,
        actor_id=actor_id,
        actor_username=actor_username,
        action="chown_sandbox_file",
        target_type="sandbox_file",
        target_identifier=updated["relative_path"],
        command_executed=res.command_display,
        status="success",
        details=(
            f"Changed ownership from {previous['owner']}:{previous['group']} "
            f"to {updated['owner']}:{updated['group']}."
        ),
        ip_address=ip_address,
    )
    return updated

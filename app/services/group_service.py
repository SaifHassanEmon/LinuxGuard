"""Linux test group management and membership assignment service."""

from __future__ import annotations

import grp
import sqlite3
from datetime import datetime, timezone
from typing import Any

from app.services.audit_service import log_audit_event
from app.services.linux_command import run_linux_command
from app.services.safety_guard import (
    SafetyViolationError,
    validate_test_groupname,
    validate_test_username,
)


class GroupManagementError(RuntimeError):
    """Raised when a Linux group operation fails."""


def _utc_now_str() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _lookup_linux_gid(group_name: str) -> int | None:
    try:
        return int(grp.getgrnam(group_name).gr_gid)
    except KeyError:
        res = run_linux_command("getent", ["group", group_name], use_sudo=False)
        if res.success and res.stdout:
            parts = res.stdout.split(":")
            if len(parts) >= 3 and parts[2].isdigit():
                return int(parts[2])
        return None


def list_managed_groups(
    conn: sqlite3.Connection, *, include_deleted: bool = False
) -> list[dict[str, Any]]:
    """Return managed Linux test groups along with active member usernames."""
    where_clause = "" if include_deleted else "WHERE lg.status != 'deleted'"
    groups = [
        dict(row)
        for row in conn.execute(
            f"""
            SELECT lg.*, au.username AS created_by_username
            FROM linux_groups lg
            LEFT JOIN app_users au ON au.id = lg.created_by
            {where_clause}
            ORDER BY lg.id DESC
            """
        ).fetchall()
    ]

    member_rows = conn.execute(
        """
        SELECT lug.linux_group_id, lu.username
        FROM linux_user_groups lug
        JOIN linux_users lu ON lu.id = lug.linux_user_id
        WHERE lu.status != 'deleted'
        ORDER BY lu.username ASC
        """
    ).fetchall()

    members_by_group: dict[int, list[str]] = {}
    for m in member_rows:
        members_by_group.setdefault(m["linux_group_id"], []).append(m["username"])

    for group in groups:
        group["members"] = members_by_group.get(group["id"], [])
    return groups


def create_linux_group(
    conn: sqlite3.Connection,
    *,
    actor_id: int | None,
    actor_username: str,
    group_name: str,
    description: str = "",
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Create a dedicated Linux test group in Ubuntu WSL and record it in SQLite."""
    try:
        safe_group = validate_test_groupname(group_name)
    except SafetyViolationError as exc:
        log_audit_event(
            conn,
            actor_id=actor_id,
            actor_username=actor_username,
            action="create_linux_group",
            target_type="linux_group",
            target_identifier=str(group_name),
            status="blocked",
            details=str(exc),
            ip_address=ip_address,
        )
        raise

    res = run_linux_command("groupadd", [safe_group])
    if not res.success:
        log_audit_event(
            conn,
            actor_id=actor_id,
            actor_username=actor_username,
            action="create_linux_group",
            target_type="linux_group",
            target_identifier=safe_group,
            command_executed=res.command_display,
            status="failure",
            details=res.stderr or "groupadd failed.",
            ip_address=ip_address,
        )
        raise GroupManagementError(res.stderr or f"Failed to create group '{safe_group}'.")

    linux_gid = _lookup_linux_gid(safe_group)
    conn.execute(
        """
        INSERT INTO linux_groups (group_name, linux_gid, description, status, created_by)
        VALUES (?, ?, ?, 'active', ?)
        ON CONFLICT(group_name) DO UPDATE SET
            linux_gid = excluded.linux_gid,
            description = excluded.description,
            status = 'active',
            updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
        """,
        (safe_group, linux_gid, description.strip(), actor_id),
    )
    conn.commit()

    row = conn.execute(
        "SELECT * FROM linux_groups WHERE group_name = ?", (safe_group,)
    ).fetchone()
    log_audit_event(
        conn,
        actor_id=actor_id,
        actor_username=actor_username,
        action="create_linux_group",
        target_type="linux_group",
        target_identifier=safe_group,
        linux_group_id=row["id"] if row else None,
        command_executed=res.command_display,
        status="success",
        details=f"Created Linux test group '{safe_group}' (GID={linux_gid}).",
        ip_address=ip_address,
    )
    result = dict(row)
    result["members"] = []
    return result


def delete_linux_group(
    conn: sqlite3.Connection,
    *,
    actor_id: int | None,
    actor_username: str,
    group_name: str,
    ip_address: str | None = None,
) -> None:
    """Delete a managed Linux test group and mark it deleted in SQLite."""
    try:
        safe_group = validate_test_groupname(group_name)
    except SafetyViolationError as exc:
        log_audit_event(
            conn,
            actor_id=actor_id,
            actor_username=actor_username,
            action="delete_linux_group",
            target_type="linux_group",
            target_identifier=str(group_name),
            status="blocked",
            details=str(exc),
            ip_address=ip_address,
        )
        raise

    res = run_linux_command("groupdel", [safe_group])
    if not res.success:
        log_audit_event(
            conn,
            actor_id=actor_id,
            actor_username=actor_username,
            action="delete_linux_group",
            target_type="linux_group",
            target_identifier=safe_group,
            command_executed=res.command_display,
            status="failure",
            details=res.stderr or "groupdel failed.",
            ip_address=ip_address,
        )
        raise GroupManagementError(res.stderr or f"Failed to delete group '{safe_group}'.")

    row = conn.execute(
        "SELECT id FROM linux_groups WHERE group_name = ?", (safe_group,)
    ).fetchone()
    if row is not None:
        conn.execute("DELETE FROM linux_user_groups WHERE linux_group_id = ?", (row["id"],))
        conn.execute(
            "UPDATE linux_groups SET status = 'deleted', updated_at = ? WHERE id = ?",
            (_utc_now_str(), row["id"]),
        )
        conn.commit()

    log_audit_event(
        conn,
        actor_id=actor_id,
        actor_username=actor_username,
        action="delete_linux_group",
        target_type="linux_group",
        target_identifier=safe_group,
        linux_group_id=row["id"] if row else None,
        command_executed=res.command_display,
        status="success",
        details=f"Deleted Linux test group '{safe_group}'.",
        ip_address=ip_address,
    )


def _update_group_membership(
    conn: sqlite3.Connection,
    *,
    actor_id: int | None,
    actor_username: str,
    username: str,
    group_name: str,
    add: bool,
    ip_address: str | None = None,
) -> None:
    action_name = "add_user_to_group" if add else "remove_user_from_group"
    try:
        safe_user = validate_test_username(username)
        safe_group = validate_test_groupname(group_name)
    except SafetyViolationError as exc:
        log_audit_event(
            conn,
            actor_id=actor_id,
            actor_username=actor_username,
            action=action_name,
            target_type="linux_group",
            target_identifier=f"{group_name}:{username}",
            status="blocked",
            details=str(exc),
            ip_address=ip_address,
        )
        raise

    flag = "-a" if add else "-d"
    res = run_linux_command("gpasswd", [flag, safe_user, safe_group])
    if not res.success:
        log_audit_event(
            conn,
            actor_id=actor_id,
            actor_username=actor_username,
            action=action_name,
            target_type="linux_group",
            target_identifier=f"{safe_group}:{safe_user}",
            command_executed=res.command_display,
            status="failure",
            details=res.stderr or "gpasswd failed.",
            ip_address=ip_address,
        )
        raise GroupManagementError(
            res.stderr or f"Failed to update membership of '{safe_user}' in '{safe_group}'."
        )

    user_row = conn.execute(
        "SELECT id FROM linux_users WHERE username = ? AND status != 'deleted'",
        (safe_user,),
    ).fetchone()
    group_row = conn.execute(
        "SELECT id FROM linux_groups WHERE group_name = ? AND status = 'active'",
        (safe_group,),
    ).fetchone()

    if user_row is not None and group_row is not None:
        if add:
            conn.execute(
                """
                INSERT OR IGNORE INTO linux_user_groups (linux_user_id, linux_group_id, assigned_by)
                VALUES (?, ?, ?)
                """,
                (user_row["id"], group_row["id"], actor_id),
            )
        else:
            conn.execute(
                """
                DELETE FROM linux_user_groups
                WHERE linux_user_id = ? AND linux_group_id = ?
                """,
                (user_row["id"], group_row["id"]),
            )
        conn.commit()

    log_audit_event(
        conn,
        actor_id=actor_id,
        actor_username=actor_username,
        action=action_name,
        target_type="linux_group",
        target_identifier=f"{safe_group}:{safe_user}",
        linux_user_id=user_row["id"] if user_row else None,
        linux_group_id=group_row["id"] if group_row else None,
        command_executed=res.command_display,
        status="success",
        details=f"{'Added' if add else 'Removed'} '{safe_user}' {'to' if add else 'from'} '{safe_group}'.",
        ip_address=ip_address,
    )


def add_user_to_group(
    conn: sqlite3.Connection,
    *,
    actor_id: int | None,
    actor_username: str,
    username: str,
    group_name: str,
    ip_address: str | None = None,
) -> None:
    """Add a managed Linux test user to a managed Linux test group."""
    _update_group_membership(
        conn,
        actor_id=actor_id,
        actor_username=actor_username,
        username=username,
        group_name=group_name,
        add=True,
        ip_address=ip_address,
    )


def remove_user_from_group(
    conn: sqlite3.Connection,
    *,
    actor_id: int | None,
    actor_username: str,
    username: str,
    group_name: str,
    ip_address: str | None = None,
) -> None:
    """Remove a managed Linux test user from a managed Linux test group."""
    _update_group_membership(
        conn,
        actor_id=actor_id,
        actor_username=actor_username,
        username=username,
        group_name=group_name,
        add=False,
        ip_address=ip_address,
    )

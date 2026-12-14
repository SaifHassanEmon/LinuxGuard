"""Linux test user provisioning, lifecycle management, and CSV bulk creation."""

from __future__ import annotations

import csv
import io
import pwd
import sqlite3
from datetime import datetime, timezone
from typing import Any

from app.services.audit_service import log_audit_event
from app.services.linux_command import run_linux_command
from app.services.password_service import (
    PolicyValidationError,
    apply_linux_password_and_aging,
    enforce_password_complexity,
)
from app.services.safety_guard import (
    SafetyViolationError,
    validate_shell,
    validate_test_groupname,
    validate_test_username,
)


class UserManagementError(RuntimeError):
    """Raised when a Linux user command fails."""


def _utc_now_str() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _lookup_linux_uid(username: str) -> int | None:
    try:
        return int(pwd.getpwnam(username).pw_uid)
    except KeyError:
        res = run_linux_command("id", ["-u", username], use_sudo=False)
        if res.success and res.stdout.isdigit():
            return int(res.stdout)
        return None


def list_managed_users(
    conn: sqlite3.Connection, *, include_deleted: bool = False
) -> list[dict[str, Any]]:
    """Return managed Linux test users along with policy and group metadata."""
    where_clause = "" if include_deleted else "WHERE lu.status != 'deleted'"
    rows = conn.execute(
        f"""
        SELECT
            lu.*,
            lg.group_name AS primary_group_name,
            pp.name AS policy_name,
            au.username AS created_by_username
        FROM linux_users lu
        LEFT JOIN linux_groups lg ON lg.id = lu.primary_group_id
        LEFT JOIN password_policies pp ON pp.id = lu.policy_id
        LEFT JOIN app_users au ON au.id = lu.created_by
        {where_clause}
        ORDER BY lu.id DESC
        """
    ).fetchall()
    return [dict(row) for row in rows]


def create_linux_user(
    conn: sqlite3.Connection,
    *,
    actor_id: int | None,
    actor_username: str,
    username: str,
    password: str,
    shell: str = "/bin/bash",
    primary_group: str | None = None,
    batch_id: int | None = None,
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Create a dedicated Linux test account in Ubuntu WSL and record it in SQLite."""
    try:
        safe_username = validate_test_username(username)
        safe_shell = validate_shell(shell)
        safe_group = validate_test_groupname(primary_group) if primary_group else None
        policy = enforce_password_complexity(conn, password)
    except (SafetyViolationError, PolicyValidationError) as exc:
        log_audit_event(
            conn,
            actor_id=actor_id,
            actor_username=actor_username,
            action="create_linux_user",
            target_type="linux_user",
            target_identifier=str(username),
            status="blocked",
            details=str(exc),
            ip_address=ip_address,
        )
        raise

    home_dir = f"/home/{safe_username}"
    useradd_args = ["-m", "-d", home_dir, "-s", safe_shell]
    if safe_group:
        useradd_args.extend(["-g", safe_group])
    useradd_args.append(safe_username)

    res = run_linux_command("useradd", useradd_args)
    if not res.success:
        log_audit_event(
            conn,
            actor_id=actor_id,
            actor_username=actor_username,
            action="create_linux_user",
            target_type="linux_user",
            target_identifier=safe_username,
            command_executed=res.command_display,
            status="failure",
            details=res.stderr or "useradd failed.",
            ip_address=ip_address,
        )
        raise UserManagementError(res.stderr or f"Failed to create Linux user '{safe_username}'.")

    linux_uid = _lookup_linux_uid(safe_username)
    group_row = (
        conn.execute(
            "SELECT id FROM linux_groups WHERE group_name = ? AND status = 'active'",
            (safe_group,),
        ).fetchone()
        if safe_group
        else None
    )

    cursor = conn.execute(
        """
        INSERT INTO linux_users (
            username, linux_uid, primary_group_id, home_dir, shell,
            status, policy_id, batch_id, created_by
        )
        VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?)
        ON CONFLICT(username) DO UPDATE SET
            linux_uid = excluded.linux_uid,
            primary_group_id = excluded.primary_group_id,
            home_dir = excluded.home_dir,
            shell = excluded.shell,
            status = 'active',
            policy_id = excluded.policy_id,
            batch_id = excluded.batch_id,
            updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
        """,
        (
            safe_username,
            linux_uid,
            group_row["id"] if group_row else None,
            home_dir,
            safe_shell,
            policy.get("id"),
            batch_id,
            actor_id,
        ),
    )
    conn.commit()
    linux_user_id = int(cursor.lastrowid) if cursor.lastrowid else None

    if linux_user_id is None:
        row = conn.execute(
            "SELECT id FROM linux_users WHERE username = ?", (safe_username,)
        ).fetchone()
        linux_user_id = row["id"] if row else None

    try:
        apply_linux_password_and_aging(
            conn,
            actor_id=actor_id,
            actor_username=actor_username,
            username=safe_username,
            password=password,
            policy=policy or None,
            ip_address=ip_address,
        )
    except Exception:
        # Roll back half-provisioned Linux user so no passwordless account remains.
        run_linux_command("userdel", ["-r", safe_username])
        if linux_user_id is not None:
            conn.execute(
                "UPDATE linux_users SET status = 'deleted', updated_at = ? WHERE id = ?",
                (_utc_now_str(), linux_user_id),
            )
            conn.commit()
        raise

    log_audit_event(
        conn,
        actor_id=actor_id,
        actor_username=actor_username,
        action="create_linux_user",
        target_type="linux_user",
        target_identifier=safe_username,
        linux_user_id=linux_user_id,
        command_executed=res.command_display,
        status="success",
        details=f"Provisioned Linux test user '{safe_username}' (UID={linux_uid}, shell={safe_shell}).",
        ip_address=ip_address,
    )

    created_row = conn.execute(
        "SELECT * FROM linux_users WHERE username = ?", (safe_username,)
    ).fetchone()
    return dict(created_row)


def set_linux_user_lock(
    conn: sqlite3.Connection,
    *,
    actor_id: int | None,
    actor_username: str,
    username: str,
    locked: bool,
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Lock or unlock an existing managed Linux test user."""
    action_name = "lock_linux_user" if locked else "unlock_linux_user"
    try:
        safe_username = validate_test_username(username)
    except SafetyViolationError as exc:
        log_audit_event(
            conn,
            actor_id=actor_id,
            actor_username=actor_username,
            action=action_name,
            target_type="linux_user",
            target_identifier=str(username),
            status="blocked",
            details=str(exc),
            ip_address=ip_address,
        )
        raise

    flag = "-L" if locked else "-U"
    res = run_linux_command("usermod", [flag, safe_username])
    if not res.success:
        log_audit_event(
            conn,
            actor_id=actor_id,
            actor_username=actor_username,
            action=action_name,
            target_type="linux_user",
            target_identifier=safe_username,
            command_executed=res.command_display,
            status="failure",
            details=res.stderr or "usermod failed.",
            ip_address=ip_address,
        )
        raise UserManagementError(res.stderr or f"Failed to update lock state for '{safe_username}'.")

    new_status = "locked" if locked else "active"
    conn.execute(
        "UPDATE linux_users SET status = ?, updated_at = ? WHERE username = ?",
        (new_status, _utc_now_str(), safe_username),
    )
    conn.commit()

    row = conn.execute(
        "SELECT * FROM linux_users WHERE username = ?", (safe_username,)
    ).fetchone()
    log_audit_event(
        conn,
        actor_id=actor_id,
        actor_username=actor_username,
        action=action_name,
        target_type="linux_user",
        target_identifier=safe_username,
        linux_user_id=row["id"] if row else None,
        command_executed=res.command_display,
        status="success",
        details=f"Set Linux user status to '{new_status}'.",
        ip_address=ip_address,
    )
    return dict(row) if row else {"username": safe_username, "status": new_status}


def delete_linux_user(
    conn: sqlite3.Connection,
    *,
    actor_id: int | None,
    actor_username: str,
    username: str,
    remove_home: bool = True,
    ip_address: str | None = None,
) -> None:
    """Delete a managed Linux test user from Ubuntu WSL and mark deleted in SQLite."""
    try:
        safe_username = validate_test_username(username)
    except SafetyViolationError as exc:
        log_audit_event(
            conn,
            actor_id=actor_id,
            actor_username=actor_username,
            action="delete_linux_user",
            target_type="linux_user",
            target_identifier=str(username),
            status="blocked",
            details=str(exc),
            ip_address=ip_address,
        )
        raise

    args = ["-r", safe_username] if remove_home else [safe_username]
    res = run_linux_command("userdel", args)
    if not res.success:
        log_audit_event(
            conn,
            actor_id=actor_id,
            actor_username=actor_username,
            action="delete_linux_user",
            target_type="linux_user",
            target_identifier=safe_username,
            command_executed=res.command_display,
            status="failure",
            details=res.stderr or "userdel failed.",
            ip_address=ip_address,
        )
        raise UserManagementError(res.stderr or f"Failed to delete Linux user '{safe_username}'.")

    row = conn.execute(
        "SELECT id FROM linux_users WHERE username = ?", (safe_username,)
    ).fetchone()
    if row is not None:
        conn.execute("DELETE FROM linux_user_groups WHERE linux_user_id = ?", (row["id"],))
        conn.execute(
            "UPDATE linux_users SET status = 'deleted', updated_at = ? WHERE id = ?",
            (_utc_now_str(), row["id"]),
        )
        conn.commit()

    log_audit_event(
        conn,
        actor_id=actor_id,
        actor_username=actor_username,
        action="delete_linux_user",
        target_type="linux_user",
        target_identifier=safe_username,
        linux_user_id=row["id"] if row else None,
        command_executed=res.command_display,
        status="success",
        details=f"Deleted Linux test user '{safe_username}' (remove_home={remove_home}).",
        ip_address=ip_address,
    )


def bulk_create_users_from_csv(
    conn: sqlite3.Connection,
    *,
    actor_id: int | None,
    actor_username: str,
    filename: str,
    csv_text: str,
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Parse a CSV file and provision multiple Linux test users with per-row reporting."""
    reader = csv.DictReader(io.StringIO(csv_text.strip()))
    if not reader.fieldnames or "username" not in reader.fieldnames or "password" not in reader.fieldnames:
        raise ValueError("CSV must contain at least 'username' and 'password' header columns.")

    rows = list(reader)
    batch_cursor = conn.execute(
        """
        INSERT INTO bulk_user_batches (filename, total_rows, status, uploaded_by)
        VALUES (?, ?, 'pending', ?)
        """,
        (filename, len(rows), actor_id),
    )
    batch_id = int(batch_cursor.lastrowid)
    conn.commit()

    results: list[dict[str, Any]] = []
    success_count = 0
    failed_count = 0

    for idx, row in enumerate(rows, start=1):
        username = (row.get("username") or "").strip()
        password = row.get("password") or ""
        shell = (row.get("shell") or "/bin/bash").strip()
        primary_group = (row.get("primary_group") or "").strip() or None

        try:
            create_linux_user(
                conn,
                actor_id=actor_id,
                actor_username=actor_username,
                username=username,
                password=password,
                shell=shell,
                primary_group=primary_group,
                batch_id=batch_id,
                ip_address=ip_address,
            )
            success_count += 1
            results.append({"row": idx, "username": username, "status": "success", "message": "Created"})
        except (SafetyViolationError, PolicyValidationError, UserManagementError, ValueError) as exc:
            failed_count += 1
            results.append({"row": idx, "username": username, "status": "failed", "message": str(exc)})

    if len(rows) == 0:
        batch_status = "failed"
    elif failed_count == 0:
        batch_status = "completed"
    elif success_count == 0:
        batch_status = "failed"
    else:
        batch_status = "partial"

    conn.execute(
        """
        UPDATE bulk_user_batches
        SET success_count = ?, failed_count = ?, status = ?
        WHERE id = ?
        """,
        (success_count, failed_count, batch_status, batch_id),
    )
    conn.commit()

    log_audit_event(
        conn,
        actor_id=actor_id,
        actor_username=actor_username,
        action="bulk_create_linux_users",
        target_type="bulk_batch",
        target_identifier=filename,
        status="success" if batch_status in {"completed", "partial"} else "failure",
        details=f"Batch #{batch_id}: {success_count}/{len(rows)} created, {failed_count} failed.",
        ip_address=ip_address,
    )

    return {
        "batch_id": batch_id,
        "filename": filename,
        "total_rows": len(rows),
        "success_count": success_count,
        "failed_count": failed_count,
        "status": batch_status,
        "results": results,
    }

"""Application authentication, lockout enforcement, and RBAC permission helpers."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any

from werkzeug.security import check_password_hash, generate_password_hash

from app.services.audit_service import log_audit_event

LOCKOUT_MINUTES = 15


class AuthenticationError(Exception):
    """Raised when application login or password change fails."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _format_utc(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_utc(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _active_max_failed_attempts(conn: sqlite3.Connection) -> int:
    row = conn.execute(
        "SELECT max_failed_attempts FROM password_policies WHERE is_active = 1"
    ).fetchone()
    return int(row["max_failed_attempts"]) if row is not None else 5


def _record_web_login_event(
    conn: sqlite3.Connection,
    *,
    username: str,
    app_user_id: int | None,
    event_type: str,
    ip_address: str | None,
    user_agent: str | None,
) -> None:
    now_str = _format_utc(_utc_now())
    conn.execute(
        """
        INSERT INTO login_activities (
            source_type,
            username,
            app_user_id,
            event_type,
            ip_address,
            terminal_or_agent,
            login_at
        )
        VALUES ('web_app', ?, ?, ?, ?, ?, ?)
        """,
        (username, app_user_id, event_type, ip_address, user_agent, now_str),
    )


def _sanitize_user(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    data.pop("password_hash", None)
    return data


def get_user_by_id(conn: sqlite3.Connection, user_id: int) -> dict[str, Any] | None:
    """Fetch an application user and role metadata by ID (excluding password_hash)."""
    row = conn.execute(
        """
        SELECT
            u.id,
            u.username,
            u.email,
            u.full_name,
            u.role_id,
            r.name AS role_name,
            u.is_active,
            u.must_change_password,
            u.failed_login_attempts,
            u.locked_until,
            u.last_login_at,
            u.created_at,
            u.updated_at
        FROM app_users u
        JOIN roles r ON r.id = u.role_id
        WHERE u.id = ?
        """,
        (user_id,),
    ).fetchone()
    return dict(row) if row is not None else None


def get_user_permissions(conn: sqlite3.Connection, user_id: int) -> set[str]:
    """Return the set of RBAC permission codes granted to an application user."""
    rows = conn.execute(
        """
        SELECT p.code
        FROM app_users u
        JOIN role_permissions rp ON rp.role_id = u.role_id
        JOIN permissions p ON p.id = rp.permission_id
        WHERE u.id = ? AND u.is_active = 1
        """,
        (user_id,),
    ).fetchall()
    return {row["code"] for row in rows}


def user_has_permission(
    conn: sqlite3.Connection, user_id: int, permission_code: str
) -> bool:
    """Return True if an active application user holds the given permission."""
    row = conn.execute(
        """
        SELECT 1
        FROM app_users u
        JOIN role_permissions rp ON rp.role_id = u.role_id
        JOIN permissions p ON p.id = rp.permission_id
        WHERE u.id = ? AND u.is_active = 1 AND p.code = ?
        """,
        (user_id, permission_code),
    ).fetchone()
    return row is not None


def authenticate_user(
    conn: sqlite3.Connection,
    username: str,
    password: str,
    *,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> dict[str, Any]:
    """Authenticate a web console user and record login/audit events."""
    cleaned_username = username.strip()
    row = conn.execute(
        """
        SELECT u.*, r.name AS role_name
        FROM app_users u
        JOIN roles r ON r.id = u.role_id
        WHERE u.username = ?
        """,
        (cleaned_username,),
    ).fetchone()

    if row is None:
        _record_web_login_event(
            conn,
            username=cleaned_username,
            app_user_id=None,
            event_type="login_failed",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        log_audit_event(
            conn,
            actor_id=None,
            actor_username=cleaned_username or "anonymous",
            action="web_login",
            target_type="app_user",
            target_identifier=cleaned_username or "unknown",
            status="failure",
            details="Unknown username.",
            ip_address=ip_address,
        )
        raise AuthenticationError("Invalid username or password.")

    if not row["is_active"]:
        _record_web_login_event(
            conn,
            username=row["username"],
            app_user_id=row["id"],
            event_type="login_failed",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        log_audit_event(
            conn,
            actor_id=row["id"],
            actor_username=row["username"],
            action="web_login",
            target_type="app_user",
            target_identifier=row["username"],
            status="blocked",
            details="Account is deactivated.",
            ip_address=ip_address,
        )
        raise AuthenticationError("Account is disabled. Contact an administrator.")

    now = _utc_now()
    locked_until = _parse_utc(row["locked_until"])
    if locked_until is not None and locked_until > now:
        _record_web_login_event(
            conn,
            username=row["username"],
            app_user_id=row["id"],
            event_type="login_failed",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        log_audit_event(
            conn,
            actor_id=row["id"],
            actor_username=row["username"],
            action="web_login",
            target_type="app_user",
            target_identifier=row["username"],
            status="blocked",
            details=f"Account locked until {row['locked_until']}.",
            ip_address=ip_address,
        )
        raise AuthenticationError("Account is temporarily locked due to failed logins.")

    if not check_password_hash(row["password_hash"], password):
        attempts = int(row["failed_login_attempts"]) + 1
        max_attempts = _active_max_failed_attempts(conn)
        new_locked_until = (
            _format_utc(now + timedelta(minutes=LOCKOUT_MINUTES))
            if attempts >= max_attempts
            else None
        )
        conn.execute(
            """
            UPDATE app_users
            SET failed_login_attempts = ?, locked_until = ?, updated_at = ?
            WHERE id = ?
            """,
            (attempts, new_locked_until, _format_utc(now), row["id"]),
        )
        _record_web_login_event(
            conn,
            username=row["username"],
            app_user_id=row["id"],
            event_type="login_failed",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        log_audit_event(
            conn,
            actor_id=row["id"],
            actor_username=row["username"],
            action="web_login",
            target_type="app_user",
            target_identifier=row["username"],
            status="failure",
            details=f"Invalid password (attempt {attempts}/{max_attempts}).",
            ip_address=ip_address,
        )
        raise AuthenticationError("Invalid username or password.")

    now_str = _format_utc(now)
    conn.execute(
        """
        UPDATE app_users
        SET failed_login_attempts = 0,
            locked_until = NULL,
            last_login_at = ?,
            updated_at = ?
        WHERE id = ?
        """,
        (now_str, now_str, row["id"]),
    )
    _record_web_login_event(
        conn,
        username=row["username"],
        app_user_id=row["id"],
        event_type="login_success",
        ip_address=ip_address,
        user_agent=user_agent,
    )
    log_audit_event(
        conn,
        actor_id=row["id"],
        actor_username=row["username"],
        action="web_login",
        target_type="app_user",
        target_identifier=row["username"],
        status="success",
        details="Authenticated to UAPMS web console.",
        ip_address=ip_address,
    )

    user_dict = _sanitize_user(row)
    user_dict["failed_login_attempts"] = 0
    user_dict["locked_until"] = None
    user_dict["last_login_at"] = now_str
    user_dict["permissions"] = get_user_permissions(conn, row["id"])
    return user_dict


def record_logout(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    username: str,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> None:
    """Record a web console logout event in login_activities and audit_logs."""
    _record_web_login_event(
        conn,
        username=username,
        app_user_id=user_id,
        event_type="logout",
        ip_address=ip_address,
        user_agent=user_agent,
    )
    log_audit_event(
        conn,
        actor_id=user_id,
        actor_username=username,
        action="web_logout",
        target_type="app_user",
        target_identifier=username,
        status="success",
        details="Logged out from web console.",
        ip_address=ip_address,
    )


def change_app_user_password(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    current_password: str,
    new_password: str,
    ip_address: str | None = None,
) -> None:
    """Verify current password and update password_hash for an application user."""
    row = conn.execute(
        "SELECT id, username, password_hash FROM app_users WHERE id = ?",
        (user_id,),
    ).fetchone()
    if row is None:
        raise AuthenticationError("User not found.")

    if not check_password_hash(row["password_hash"], current_password):
        raise AuthenticationError("Current password is incorrect.")

    now_str = _format_utc(_utc_now())
    conn.execute(
        """
        UPDATE app_users
        SET password_hash = ?, must_change_password = 0, updated_at = ?
        WHERE id = ?
        """,
        (generate_password_hash(new_password), now_str, user_id),
    )
    log_audit_event(
        conn,
        actor_id=user_id,
        actor_username=row["username"],
        action="change_app_password",
        target_type="app_user",
        target_identifier=row["username"],
        status="success",
        details="Updated application account password.",
        ip_address=ip_address,
    )


def list_app_users(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Return all application console users with their assigned role."""
    rows = conn.execute(
        """
        SELECT
            u.id, u.username, u.email, u.full_name, u.role_id,
            r.name AS role_name, u.is_active, u.must_change_password,
            u.failed_login_attempts, u.locked_until, u.last_login_at, u.created_at
        FROM app_users u
        JOIN roles r ON r.id = u.role_id
        ORDER BY u.id ASC
        """
    ).fetchall()
    return [dict(row) for row in rows]


def list_roles_with_permissions(
    conn: sqlite3.Connection,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return all roles (with permission code sets) and all available permissions."""
    roles = [
        dict(row)
        for row in conn.execute("SELECT * FROM roles ORDER BY id ASC").fetchall()
    ]
    permissions = [
        dict(row)
        for row in conn.execute(
            "SELECT * FROM permissions ORDER BY category ASC, id ASC"
        ).fetchall()
    ]
    mappings = conn.execute(
        """
        SELECT rp.role_id, p.code
        FROM role_permissions rp
        JOIN permissions p ON p.id = rp.permission_id
        """
    ).fetchall()

    codes_by_role: dict[int, set[str]] = {}
    for m in mappings:
        codes_by_role.setdefault(m["role_id"], set()).add(m["code"])
    for role in roles:
        role["permission_codes"] = codes_by_role.get(role["id"], set())

    return roles, permissions


def create_app_user(
    conn: sqlite3.Connection,
    *,
    actor_id: int | None,
    actor_username: str,
    username: str,
    email: str,
    full_name: str,
    password: str,
    role_id: int,
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Create a new application operator/auditor/admin user."""
    cleaned_username = username.strip()
    if not cleaned_username:
        raise ValueError("Username cannot be empty.")
    if not password or len(password) < 8:
        raise ValueError("Application password must be at least 8 characters.")

    role_row = conn.execute("SELECT id, name FROM roles WHERE id = ?", (role_id,)).fetchone()
    if role_row is None:
        raise ValueError("Selected role does not exist.")

    cleaned_email = email.strip() or None
    cursor = conn.execute(
        """
        INSERT INTO app_users (username, email, full_name, password_hash, role_id, is_active)
        VALUES (?, ?, ?, ?, ?, 1)
        """,
        (
            cleaned_username,
            cleaned_email,
            full_name.strip(),
            generate_password_hash(password),
            role_id,
        ),
    )
    new_id = int(cursor.lastrowid)
    conn.commit()

    log_audit_event(
        conn,
        actor_id=actor_id,
        actor_username=actor_username,
        action="create_app_user",
        target_type="app_user",
        target_identifier=cleaned_username,
        status="success",
        details=f"Created web user '{cleaned_username}' with role '{role_row['name']}'.",
        ip_address=ip_address,
    )
    return get_user_by_id(conn, new_id)  # type: ignore[return-value]


def set_app_user_active(
    conn: sqlite3.Connection,
    *,
    actor_id: int | None,
    actor_username: str,
    target_user_id: int,
    active: bool,
    ip_address: str | None = None,
) -> None:
    """Enable, disable, or unlock an application user account."""
    if actor_id == target_user_id and not active:
        raise ValueError("You cannot deactivate your own active session account.")

    target = get_user_by_id(conn, target_user_id)
    if target is None:
        raise ValueError("Target application user not found.")

    now_str = _format_utc(_utc_now())
    conn.execute(
        """
        UPDATE app_users
        SET is_active = ?,
            failed_login_attempts = CASE WHEN ? = 1 THEN 0 ELSE failed_login_attempts END,
            locked_until = CASE WHEN ? = 1 THEN NULL ELSE locked_until END,
            updated_at = ?
        WHERE id = ?
        """,
        (int(active), int(active), int(active), now_str, target_user_id),
    )
    conn.commit()

    log_audit_event(
        conn,
        actor_id=actor_id,
        actor_username=actor_username,
        action="enable_app_user" if active else "disable_app_user",
        target_type="app_user",
        target_identifier=target["username"],
        status="success",
        details=f"Set app user active={active}.",
        ip_address=ip_address,
    )


def update_role_permissions(
    conn: sqlite3.Connection,
    *,
    actor_id: int | None,
    actor_username: str,
    role_id: int,
    permission_codes: list[str],
    ip_address: str | None = None,
) -> None:
    """Replace the permission set assigned to a role."""
    role = conn.execute("SELECT id, name FROM roles WHERE id = ?", (role_id,)).fetchone()
    if role is None:
        raise ValueError("Role not found.")

    if role["name"] == "admin" and "rbac.manage" not in permission_codes:
        raise ValueError("The 'admin' role must retain 'rbac.manage' permission.")

    perm_rows = conn.execute("SELECT id, code FROM permissions").fetchall()
    perm_map = {row["code"]: row["id"] for row in perm_rows}
    selected_ids = [perm_map[code] for code in permission_codes if code in perm_map]

    conn.execute("DELETE FROM role_permissions WHERE role_id = ?", (role_id,))
    conn.executemany(
        "INSERT INTO role_permissions (role_id, permission_id) VALUES (?, ?)",
        [(role_id, pid) for pid in selected_ids],
    )
    conn.commit()

    log_audit_event(
        conn,
        actor_id=actor_id,
        actor_username=actor_username,
        action="update_role_permissions",
        target_type="role",
        target_identifier=role["name"],
        status="success",
        details=f"Assigned {len(selected_ids)} permissions to role '{role['name']}'.",
        ip_address=ip_address,
    )

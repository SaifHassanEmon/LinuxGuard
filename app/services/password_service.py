"""Password policy management, complexity validation, and Linux aging enforcement."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any

from app.services.audit_service import log_audit_event
from app.services.linux_command import run_linux_command
from app.services.safety_guard import SafetyViolationError, validate_test_username

SPECIAL_CHARACTERS = frozenset("!@#$%^&*()-_=+[]{};:,.<>?/|\\~`")


class PolicyValidationError(ValueError):
    """Raised when a password violates the active password policy."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        super().__init__("; ".join(errors))


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _format_utc(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def get_active_policy(conn: sqlite3.Connection) -> dict[str, Any] | None:
    """Return the currently active password policy, if one exists."""
    row = conn.execute(
        "SELECT * FROM password_policies WHERE is_active = 1 LIMIT 1"
    ).fetchone()
    return dict(row) if row is not None else None


def list_policies(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Return all configured password policies ordered with the active policy first."""
    rows = conn.execute(
        """
        SELECT p.*, u.username AS created_by_username
        FROM password_policies p
        LEFT JOIN app_users u ON u.id = p.created_by
        ORDER BY p.is_active DESC, p.id DESC
        """
    ).fetchall()
    return [dict(row) for row in rows]


def create_policy(
    conn: sqlite3.Connection,
    *,
    actor_id: int | None,
    actor_username: str,
    name: str,
    min_length: int = 10,
    require_uppercase: bool = True,
    require_lowercase: bool = True,
    require_digit: bool = True,
    require_special: bool = True,
    max_age_days: int = 90,
    min_age_days: int = 1,
    warn_days: int = 7,
    max_failed_attempts: int = 5,
    activate: bool = False,
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Create a new password policy and optionally mark it as active."""
    cleaned_name = name.strip()
    if not cleaned_name:
        raise ValueError("Policy name cannot be empty.")

    if activate:
        conn.execute("UPDATE password_policies SET is_active = 0 WHERE is_active = 1")

    cursor = conn.execute(
        """
        INSERT INTO password_policies (
            name, min_length, require_uppercase, require_lowercase,
            require_digit, require_special, max_age_days, min_age_days,
            warn_days, max_failed_attempts, is_active, created_by
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            cleaned_name,
            int(min_length),
            int(bool(require_uppercase)),
            int(bool(require_lowercase)),
            int(bool(require_digit)),
            int(bool(require_special)),
            int(max_age_days),
            int(min_age_days),
            int(warn_days),
            int(max_failed_attempts),
            int(bool(activate)),
            actor_id,
        ),
    )
    policy_id = int(cursor.lastrowid)
    conn.commit()

    log_audit_event(
        conn,
        actor_id=actor_id,
        actor_username=actor_username,
        action="create_password_policy",
        target_type="password_policy",
        target_identifier=cleaned_name,
        status="success",
        details=f"Created policy (min_length={min_length}, max_age_days={max_age_days}, active={activate}).",
        ip_address=ip_address,
    )
    row = conn.execute(
        "SELECT * FROM password_policies WHERE id = ?", (policy_id,)
    ).fetchone()
    return dict(row)


def activate_policy(
    conn: sqlite3.Connection,
    *,
    actor_id: int | None,
    actor_username: str,
    policy_id: int,
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Activate an existing password policy (deactivating any previous one)."""
    target = conn.execute(
        "SELECT * FROM password_policies WHERE id = ?", (policy_id,)
    ).fetchone()
    if target is None:
        raise ValueError(f"Password policy ID {policy_id} not found.")

    now_str = _format_utc(_utc_now())
    conn.execute("UPDATE password_policies SET is_active = 0, updated_at = ? WHERE is_active = 1", (now_str,))
    conn.execute(
        "UPDATE password_policies SET is_active = 1, updated_at = ? WHERE id = ?",
        (now_str, policy_id),
    )
    conn.commit()

    log_audit_event(
        conn,
        actor_id=actor_id,
        actor_username=actor_username,
        action="activate_password_policy",
        target_type="password_policy",
        target_identifier=target["name"],
        status="success",
        details=f"Activated password policy ID {policy_id}.",
        ip_address=ip_address,
    )
    row = conn.execute(
        "SELECT * FROM password_policies WHERE id = ?", (policy_id,)
    ).fetchone()
    return dict(row)


def validate_password_against_policy(
    password: str,
    policy: dict[str, Any] | None = None,
) -> list[str]:
    """Return a list of policy violation descriptions for `password`."""
    if not isinstance(password, str) or not password:
        return ["Password cannot be empty."]

    rules = policy or {
        "min_length": 8,
        "require_uppercase": 1,
        "require_lowercase": 1,
        "require_digit": 1,
        "require_special": 1,
    }

    errors: list[str] = []
    min_length = int(rules["min_length"])
    if len(password) < min_length:
        errors.append(f"Password must be at least {min_length} characters long.")
    if rules["require_uppercase"] and not any(ch.isupper() for ch in password):
        errors.append("Password must include at least one uppercase letter.")
    if rules["require_lowercase"] and not any(ch.islower() for ch in password):
        errors.append("Password must include at least one lowercase letter.")
    if rules["require_digit"] and not any(ch.isdigit() for ch in password):
        errors.append("Password must include at least one digit.")
    if rules["require_special"] and not any(ch in SPECIAL_CHARACTERS for ch in password):
        errors.append("Password must include at least one special character.")

    return errors


def enforce_password_complexity(
    conn: sqlite3.Connection,
    password: str,
    *,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate `password` against the active policy and raise on violations."""
    effective_policy = policy or get_active_policy(conn)
    errors = validate_password_against_policy(password, effective_policy)
    if errors:
        raise PolicyValidationError(errors)
    return effective_policy or {}


def apply_linux_password_and_aging(
    conn: sqlite3.Connection,
    *,
    actor_id: int | None,
    actor_username: str,
    username: str,
    password: str | None = None,
    policy: dict[str, Any] | None = None,
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Enforce password complexity and Linux chage aging on a managed test user."""
    try:
        safe_username = validate_test_username(username)
    except SafetyViolationError as exc:
        log_audit_event(
            conn,
            actor_id=actor_id,
            actor_username=actor_username,
            action="enforce_password_policy",
            target_type="linux_user",
            target_identifier=username,
            status="blocked",
            details=str(exc),
            ip_address=ip_address,
        )
        raise

    effective_policy = policy or get_active_policy(conn)
    if effective_policy is None:
        raise ValueError("No active password policy is configured.")

    if password is not None:
        enforce_password_complexity(conn, password, policy=effective_policy)
        pw_res = run_linux_command(
            "chpasswd",
            stdin_text=f"{safe_username}:{password}\n",
        )
        if not pw_res.success:
            log_audit_event(
                conn,
                actor_id=actor_id,
                actor_username=actor_username,
                action="set_linux_password",
                target_type="linux_user",
                target_identifier=safe_username,
                command_executed=pw_res.command_display,
                status="failure",
                details=pw_res.stderr or "chpasswd failed.",
                ip_address=ip_address,
            )
            raise RuntimeError(pw_res.stderr or "Failed to update Linux user password.")

    chage_args = [
        "-M",
        str(effective_policy["max_age_days"]),
        "-m",
        str(effective_policy["min_age_days"]),
        "-W",
        str(effective_policy["warn_days"]),
        safe_username,
    ]
    chage_res = run_linux_command("chage", chage_args)
    if not chage_res.success:
        log_audit_event(
            conn,
            actor_id=actor_id,
            actor_username=actor_username,
            action="enforce_password_policy",
            target_type="linux_user",
            target_identifier=safe_username,
            command_executed=chage_res.command_display,
            status="failure",
            details=chage_res.stderr or "chage failed.",
            ip_address=ip_address,
        )
        raise RuntimeError(chage_res.stderr or "Failed to apply chage aging policy.")

    now = _utc_now()
    expires_at = _format_utc(now + timedelta(days=int(effective_policy["max_age_days"])))
    conn.execute(
        """
        UPDATE linux_users
        SET policy_id = ?, password_expires_at = ?, updated_at = ?
        WHERE username = ?
        """,
        (effective_policy["id"], expires_at, _format_utc(now), safe_username),
    )
    conn.commit()

    user_row = conn.execute(
        "SELECT id FROM linux_users WHERE username = ?", (safe_username,)
    ).fetchone()
    log_audit_event(
        conn,
        actor_id=actor_id,
        actor_username=actor_username,
        action="enforce_password_policy",
        target_type="linux_user",
        target_identifier=safe_username,
        linux_user_id=user_row["id"] if user_row else None,
        command_executed=chage_res.command_display,
        status="success",
        details=f"Applied policy '{effective_policy['name']}' (expires {expires_at}).",
        ip_address=ip_address,
    )
    return {
        "username": safe_username,
        "policy_name": effective_policy["name"],
        "password_expires_at": expires_at,
    }

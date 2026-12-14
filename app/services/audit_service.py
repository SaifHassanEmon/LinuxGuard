"""Audit log persistence and query helpers."""

from __future__ import annotations

import sqlite3
from typing import Any


def log_audit_event(
    conn: sqlite3.Connection,
    *,
    actor_id: int | None,
    actor_username: str,
    action: str,
    target_type: str,
    target_identifier: str,
    status: str,
    command_executed: str | None = None,
    details: str | None = None,
    linux_user_id: int | None = None,
    linux_group_id: int | None = None,
    ip_address: str | None = None,
) -> int:
    """Insert an immutable audit record and return its row ID."""
    cursor = conn.execute(
        """
        INSERT INTO audit_logs (
            actor_id,
            actor_username,
            action,
            target_type,
            target_identifier,
            linux_user_id,
            linux_group_id,
            command_executed,
            status,
            details,
            ip_address
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            actor_id,
            actor_username,
            action,
            target_type,
            target_identifier,
            linux_user_id,
            linux_group_id,
            command_executed,
            status,
            details,
            ip_address,
        ),
    )
    conn.commit()
    return int(cursor.lastrowid)


def list_audit_logs(
    conn: sqlite3.Connection,
    *,
    status: str | None = None,
    target_type: str | None = None,
    actor_username: str | None = None,
    search: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Query audit logs ordered newest-first with optional filters."""
    clauses: list[str] = []
    params: list[Any] = []

    if status:
        clauses.append("status = ?")
        params.append(status)
    if target_type:
        clauses.append("target_type = ?")
        params.append(target_type)
    if actor_username:
        clauses.append("actor_username = ?")
        params.append(actor_username)
    if search:
        clauses.append(
            "(action LIKE ? OR target_identifier LIKE ? OR COALESCE(details, '') LIKE ?)"
        )
        pattern = f"%{search}%"
        params.extend([pattern, pattern, pattern])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.extend([max(1, min(limit, 500)), max(0, offset)])

    rows = conn.execute(
        f"""
        SELECT
            id,
            actor_id,
            actor_username,
            action,
            target_type,
            target_identifier,
            linux_user_id,
            linux_group_id,
            command_executed,
            status,
            details,
            ip_address,
            created_at
        FROM audit_logs
        {where_sql}
        ORDER BY created_at DESC, id DESC
        LIMIT ? OFFSET ?
        """,
        params,
    ).fetchall()
    return [dict(row) for row in rows]

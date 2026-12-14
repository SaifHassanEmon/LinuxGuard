"""Ubuntu WSL login/session activity monitoring and SQLite synchronization."""

from __future__ import annotations

import os
import re
import sqlite3
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.services.linux_command import run_linux_command

# Linux x86_64 glibc struct utmpx layout (384 bytes):
# short ut_type (2B + 2B pad), int ut_pid (4B), char ut_line[32], char ut_id[4],
# char ut_user[32], char ut_host[256], exit_status (4B), int ut_session (4B),
# timeval tv_sec/tv_usec (8B), int32 ut_addr_v6[4] (16B), char unused[20]
UTMP_STRUCT = struct.Struct("hi32s4s32s256sii4i20s")
UTMP_USER_PROCESS = 7
UTMP_DEAD_PROCESS = 8

WHO_LINE_RE = re.compile(
    r"^(?P<username>\S+)\s+(?P<terminal>\S+)\s+(?P<login_at>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2})(?:\s+\((?P<host>[^)]+)\))?"
)
AUTH_OPEN_RE = re.compile(
    r"^(?P<ts>\S+)\s+\S+\s+\S+:.*session opened for user (?P<username>[a-zA-Z0-9_.-]+)"
)
AUTH_FAIL_RE = re.compile(
    r"^(?P<ts>\S+)\s+\S+\s+\S+:.*Failed password for (?:invalid user )?(?P<username>[a-zA-Z0-9_.-]+)"
)


def _decode_cstr(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()


def read_active_who_sessions() -> list[dict[str, Any]]:
    """Query active Ubuntu WSL sessions via the `who` command."""
    try:
        res = run_linux_command("who", use_sudo=False)
    except FileNotFoundError:
        return []

    if not res.success or not res.stdout:
        return []

    sessions: list[dict[str, Any]] = []
    for line in res.stdout.splitlines():
        match = WHO_LINE_RE.match(line.strip())
        if not match:
            continue
        login_dt = match.group("login_at").replace(" ", "T") + ":00Z"
        sessions.append(
            {
                "source_type": "linux_wsl",
                "username": match.group("username"),
                "event_type": "session_active",
                "terminal_or_agent": match.group("terminal"),
                "ip_address": match.group("host") or "local-wsl",
                "login_at": login_dt,
                "raw_entry": line.strip(),
            }
        )
    return sessions


def read_wtmp_history(
    wtmp_path: Path = Path("/var/log/wtmp"), *, limit: int = 30
) -> list[dict[str, Any]]:
    """Parse Linux /var/log/wtmp binary records without requiring `last`."""
    if not wtmp_path.is_file() or not os.access(wtmp_path, os.R_OK):
        return []

    data = wtmp_path.read_bytes()
    record_size = UTMP_STRUCT.size
    records: list[dict[str, Any]] = []

    for offset in range(0, len(data) - (len(data) % record_size), record_size):
        chunk = data[offset : offset + record_size]
        ut_type, _pid, ut_line, _ut_id, ut_user, ut_host, _e1, _e2, tv_sec, _tv_usec, *_rest = (
            UTMP_STRUCT.unpack(chunk)
        )
        if ut_type not in (UTMP_USER_PROCESS, UTMP_DEAD_PROCESS):
            continue
        username = _decode_cstr(ut_user)
        if not username:
            continue
        terminal = _decode_cstr(ut_line) or "tty"
        host = _decode_cstr(ut_host) or "local-wsl"
        ts = datetime.fromtimestamp(tv_sec, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        event_type = "login_success" if ut_type == UTMP_USER_PROCESS else "session_closed"
        records.append(
            {
                "source_type": "linux_wsl",
                "username": username,
                "event_type": event_type,
                "terminal_or_agent": terminal,
                "ip_address": host,
                "login_at": ts,
                "raw_entry": f"wtmp:{event_type} {username} {terminal} {ts}",
            }
        )

    records.reverse()
    return records[: max(1, limit)]


def read_auth_log_events(
    auth_log_path: Path = Path("/var/log/auth.log"), *, limit: int = 30
) -> list[dict[str, Any]]:
    """Parse readable /var/log/auth.log login/session lines if permitted."""
    if not auth_log_path.is_file() or not os.access(auth_log_path, os.R_OK):
        return []

    events: list[dict[str, Any]] = []
    lines = auth_log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    for line in reversed(lines):
        if len(events) >= limit:
            break
        open_match = AUTH_OPEN_RE.match(line)
        if open_match:
            events.append(
                {
                    "source_type": "linux_wsl",
                    "username": open_match.group("username"),
                    "event_type": "login_success",
                    "terminal_or_agent": "auth.log",
                    "ip_address": "local-wsl",
                    "login_at": open_match.group("ts"),
                    "raw_entry": line,
                }
            )
            continue

        fail_match = AUTH_FAIL_RE.match(line)
        if fail_match:
            events.append(
                {
                    "source_type": "linux_wsl",
                    "username": fail_match.group("username"),
                    "event_type": "login_failed",
                    "terminal_or_agent": "auth.log",
                    "ip_address": "local-wsl",
                    "login_at": fail_match.group("ts"),
                    "raw_entry": line,
                }
            )
    return events


def collect_wsl_login_activity(*, limit: int = 30) -> list[dict[str, Any]]:
    """Gather real Ubuntu WSL login/session events from `who`, wtmp, and auth.log."""
    combined: list[dict[str, Any]] = []
    combined.extend(read_active_who_sessions())
    combined.extend(read_wtmp_history(limit=limit))
    combined.extend(read_auth_log_events(limit=limit))
    return combined[: max(1, limit * 2)]


def sync_wsl_login_events(conn: sqlite3.Connection, *, limit: int = 30) -> int:
    """Persist newly observed Ubuntu WSL login events into login_activities."""
    events = collect_wsl_login_activity(limit=limit)
    if not events:
        return 0

    linux_users_map = {
        row["username"]: row["id"]
        for row in conn.execute("SELECT id, username FROM linux_users").fetchall()
    }

    inserted = 0
    for ev in events:
        exists = conn.execute(
            """
            SELECT 1 FROM login_activities
            WHERE source_type = ? AND username = ? AND event_type = ? AND login_at = ?
            LIMIT 1
            """,
            (ev["source_type"], ev["username"], ev["event_type"], ev["login_at"]),
        ).fetchone()
        if exists is not None:
            continue

        conn.execute(
            """
            INSERT INTO login_activities (
                source_type, username, linux_user_id, event_type,
                ip_address, terminal_or_agent, login_at, raw_entry
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ev["source_type"],
                ev["username"],
                linux_users_map.get(ev["username"]),
                ev["event_type"],
                ev.get("ip_address"),
                ev.get("terminal_or_agent"),
                ev["login_at"],
                ev.get("raw_entry"),
            ),
        )
        inserted += 1

    if inserted:
        conn.commit()
    return inserted


def list_login_activities(
    conn: sqlite3.Connection,
    *,
    source_type: str | None = None,
    username: str | None = None,
    event_type: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    """Query stored web_app and linux_wsl login activity records newest-first."""
    clauses: list[str] = []
    params: list[Any] = []

    if source_type:
        clauses.append("source_type = ?")
        params.append(source_type)
    if username:
        clauses.append("username LIKE ?")
        params.append(f"%{username}%")
    if event_type:
        clauses.append("event_type = ?")
        params.append(event_type)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(max(1, min(limit, 500)))

    rows = conn.execute(
        f"""
        SELECT *
        FROM login_activities
        {where_sql}
        ORDER BY login_at DESC, id DESC
        LIMIT ?
        """,
        params,
    ).fetchall()
    return [dict(row) for row in rows]

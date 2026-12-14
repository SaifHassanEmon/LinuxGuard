"""Initialize the UAPMS SQLite database schema and seed default RBAC/policy data."""

from __future__ import annotations

import argparse
import os
import secrets
import sqlite3
import sys
from pathlib import Path

from werkzeug.security import generate_password_hash

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.database import create_connection, get_db_path, init_db  # noqa: E402

DEFAULT_ROLES: list[tuple[str, str, int]] = [
    ("admin", "Full system administrator for all UAPMS features and RBAC settings.", 1),
    ("operator", "Manages Linux test users, groups, bulk imports, and sandbox permissions.", 1),
    ("auditor", "Read-only auditor for user records, policies, login activity, and audit logs.", 1),
]

DEFAULT_PERMISSIONS: list[tuple[str, str, str, str]] = [
    ("dashboard.view", "View Dashboard", "dashboard", "Access system overview metrics and summaries."),
    ("users.read", "View Linux Users", "users", "View managed Linux test user records."),
    ("users.create", "Create Linux Users", "users", "Provision single Linux test accounts."),
    ("users.bulk_create", "Bulk Create Linux Users", "users", "Import and provision Linux test users via CSV."),
    ("users.manage", "Manage Linux Users", "users", "Lock, unlock, or delete managed Linux test accounts."),
    ("groups.read", "View Linux Groups", "groups", "View managed Linux test groups and memberships."),
    ("groups.manage", "Manage Linux Groups", "groups", "Create, delete, and update Linux test group memberships."),
    ("rbac.read", "View RBAC Settings", "rbac", "View application users, roles, and permission mappings."),
    ("rbac.manage", "Manage RBAC Settings", "rbac", "Create app operators and modify role-permission assignments."),
    ("policies.read", "View Password Policies", "policies", "View configured password complexity and aging policies."),
    ("policies.manage", "Manage Password Policies", "policies", "Create, activate, and enforce password policies."),
    ("permissions.read", "View File Permissions", "file_permissions", "Inspect file and directory permissions in the sandbox."),
    ("permissions.manage", "Manage File Permissions", "file_permissions", "Run chmod/chown/chgrp operations inside the sandbox."),
    ("monitoring.read", "View Login Activity", "monitoring", "View web console and Ubuntu WSL login activity."),
    ("audit.read", "View Audit Logs", "audit", "Search and export immutable administrative audit logs."),
]

ROLE_PERMISSION_MAP: dict[str, list[str]] = {
    "admin": [perm[0] for perm in DEFAULT_PERMISSIONS],
    "operator": [
        "dashboard.view",
        "users.read",
        "users.create",
        "users.bulk_create",
        "users.manage",
        "groups.read",
        "groups.manage",
        "policies.read",
        "permissions.read",
        "permissions.manage",
        "monitoring.read",
        "audit.read",
    ],
    "auditor": [
        "dashboard.view",
        "users.read",
        "groups.read",
        "rbac.read",
        "policies.read",
        "permissions.read",
        "monitoring.read",
        "audit.read",
    ],
}


def seed_roles_and_permissions(conn: sqlite3.Connection) -> None:
    """Insert default RBAC roles, permissions, and role-permission mappings."""
    conn.executemany(
        """
        INSERT OR IGNORE INTO roles (name, description, is_system)
        VALUES (?, ?, ?)
        """,
        DEFAULT_ROLES,
    )
    conn.executemany(
        """
        INSERT OR IGNORE INTO permissions (code, name, category, description)
        VALUES (?, ?, ?, ?)
        """,
        DEFAULT_PERMISSIONS,
    )

    role_ids = {
        row["name"]: row["id"]
        for row in conn.execute("SELECT id, name FROM roles").fetchall()
    }
    perm_ids = {
        row["code"]: row["id"]
        for row in conn.execute("SELECT id, code FROM permissions").fetchall()
    }

    mappings = [
        (role_ids[role_name], perm_ids[perm_code])
        for role_name, perm_codes in ROLE_PERMISSION_MAP.items()
        for perm_code in perm_codes
    ]
    conn.executemany(
        """
        INSERT OR IGNORE INTO role_permissions (role_id, permission_id)
        VALUES (?, ?)
        """,
        mappings,
    )


def seed_default_admin(
    conn: sqlite3.Connection,
    username: str,
    password: str | None,
) -> tuple[bool, str | None]:
    """Create the initial web console admin account if it does not already exist."""
    existing = conn.execute(
        "SELECT id FROM app_users WHERE username = ?",
        (username,),
    ).fetchone()
    if existing is not None:
        return False, None

    admin_role = conn.execute(
        "SELECT id FROM roles WHERE name = 'admin'"
    ).fetchone()
    if admin_role is None:
        raise RuntimeError("Default 'admin' role must exist before seeding admin user.")

    generated_password: str | None = None
    raw_password = password or os.environ.get("UAPMS_ADMIN_PASSWORD")
    if not raw_password:
        raw_password = secrets.token_urlsafe(12)
        generated_password = raw_password

    password_hash = generate_password_hash(raw_password)
    cursor = conn.execute(
        """
        INSERT INTO app_users (
            username, email, full_name, password_hash, role_id, is_active, must_change_password
        )
        VALUES (?, ?, ?, ?, ?, 1, 1)
        """,
        (username, f"{username}@localhost.localdomain", "System Administrator", password_hash, admin_role["id"]),
    )
    admin_id = cursor.lastrowid

    conn.execute(
        """
        INSERT INTO audit_logs (
            actor_id, actor_username, action, target_type, target_identifier, status, details
        )
        VALUES (?, ?, 'database_initialized', 'system', 'uapms.db', 'success', ?)
        """,
        (admin_id, username, "Initialized SQLite schema, default RBAC roles, and initial admin user."),
    )
    return True, generated_password


def seed_default_password_policy(conn: sqlite3.Connection, admin_username: str) -> None:
    """Insert a default active password policy if no active policy exists yet."""
    active_policy = conn.execute(
        "SELECT id FROM password_policies WHERE is_active = 1"
    ).fetchone()
    if active_policy is not None:
        return

    admin_row = conn.execute(
        "SELECT id FROM app_users WHERE username = ?",
        (admin_username,),
    ).fetchone()
    admin_id = admin_row["id"] if admin_row is not None else None

    conn.execute(
        """
        INSERT OR IGNORE INTO password_policies (
            name, min_length, require_uppercase, require_lowercase,
            require_digit, require_special, max_age_days, min_age_days,
            warn_days, max_failed_attempts, is_active, created_by
        )
        VALUES ('Standard Policy', 10, 1, 1, 1, 1, 90, 1, 7, 5, 1, ?)
        """,
        (admin_id,),
    )


def initialize_database(
    db_path: Path | str | None = None,
    admin_username: str = "admin",
    admin_password: str | None = None,
) -> tuple[Path, bool, str | None]:
    """Initialize schema and seed default records in a single transaction."""
    resolved_path = init_db(db_path)
    conn = create_connection(resolved_path)
    try:
        seed_roles_and_permissions(conn)
        created_admin, generated_password = seed_default_admin(
            conn, username=admin_username, password=admin_password
        )
        seed_default_password_policy(conn, admin_username=admin_username)
        conn.commit()
    finally:
        conn.close()

    return resolved_path, created_admin, generated_password


def main() -> None:
    parser = argparse.ArgumentParser(description="Initialize the UAPMS SQLite database.")
    parser.add_argument("--db-path", type=Path, default=None, help="Override SQLite DB file path.")
    parser.add_argument("--admin-username", default="admin", help="Initial admin username.")
    parser.add_argument("--admin-password", default=None, help="Initial admin password (or UAPMS_ADMIN_PASSWORD).")
    args = parser.parse_args()

    resolved_path, created_admin, generated_password = initialize_database(
        db_path=args.db_path or get_db_path(),
        admin_username=args.admin_username,
        admin_password=args.admin_password,
    )
    print(f"Database initialized at: {resolved_path}")
    if created_admin:
        print(f"Created initial web admin user: {args.admin_username}")
        if generated_password:
            print(f"Generated temporary admin password (change on first login): {generated_password}")
    else:
        print(f"Admin user '{args.admin_username}' already exists; skipped creation.")


if __name__ == "__main__":
    main()

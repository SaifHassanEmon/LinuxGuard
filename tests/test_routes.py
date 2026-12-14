"""Integration tests for Flask routes, CSRF protection, and RBAC enforcement."""

from __future__ import annotations

from pathlib import Path

import pytest

from app import create_app
from app.config import TestConfig
from app.database import create_connection
from app.services.auth_service import create_app_user
from app.services.linux_command import CommandResult
from scripts.init_db import initialize_database


@pytest.fixture()
def client_and_app(tmp_path: Path):
    db_path = tmp_path / "routes_test.db"
    sandbox = tmp_path / "sandbox_files"
    sandbox.mkdir()
    initialize_database(db_path=db_path, admin_username="admin", admin_password="AdminPass#123")

    conn = create_connection(db_path)
    try:
        auditor_role_id = conn.execute(
            "SELECT id FROM roles WHERE name = 'auditor'"
        ).fetchone()["id"]
        create_app_user(
            conn,
            actor_id=1,
            actor_username="admin",
            username="auditor1",
            email="auditor1@localhost.localdomain",
            full_name="Test Auditor",
            password="AuditorPass#123",
            role_id=auditor_role_id,
        )
    finally:
        conn.close()

    app = create_app(TestConfig)
    app.config["DATABASE_PATH"] = db_path
    app.config["SANDBOX_ROOT"] = sandbox
    return app.test_client(), app


def _login(client, username: str, password: str):
    return client.post(
        "/login",
        data={"username": username, "password": password},
        follow_redirects=True,
    )


def test_unauthenticated_redirects_to_login(client_and_app) -> None:
    client, _app = client_and_app
    resp = client.get("/")
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]


def test_csrf_protection_blocks_missing_token(tmp_path: Path) -> None:
    db_path = tmp_path / "csrf.db"
    initialize_database(db_path=db_path, admin_username="admin", admin_password="AdminPass#123")
    app = create_app(
        {
            "TESTING": True,
            "CSRF_ENABLED": True,
            "DATABASE_PATH": db_path,
            "SANDBOX_ROOT": tmp_path / "sandbox",
        }
    )
    client = app.test_client()
    resp = client.post("/login", data={"username": "admin", "password": "AdminPass#123"})
    assert resp.status_code == 400


def test_rbac_blocks_auditor_from_mutations(client_and_app) -> None:
    client, _app = client_and_app
    resp = _login(client, "auditor1", "AuditorPass#123")
    assert resp.status_code == 200
    assert b"System Overview" in resp.data

    assert client.get("/users").status_code == 200
    assert client.get("/monitoring/audits").status_code == 200

    assert client.post("/users/create", data={"username": "uapms_x", "password": "StrongPass#2026"}).status_code == 403
    assert client.post("/groups/create", data={"group_name": "uapms_gx"}).status_code == 403
    assert client.post("/rbac/users/create", data={"username": "op2", "password": "OpPass#1234", "role_id": 2}).status_code == 403
    assert client.post("/policies/create", data={"name": "Bypass"}).status_code == 403
    assert client.post("/permissions/create", data={"relative_path": "f.txt"}).status_code == 403


def test_admin_pages_sandbox_policies_and_exports(client_and_app) -> None:
    client, _app = client_and_app
    login_resp = _login(client, "admin", "AdminPass#123")
    assert login_resp.status_code == 200
    assert b"System Overview" in login_resp.data

    for path in (
        "/",
        "/users",
        "/users/bulk",
        "/groups",
        "/rbac",
        "/policies",
        "/permissions",
        "/monitoring/logins",
        "/monitoring/audits",
    ):
        page = client.get(path)
        assert page.status_code == 200, f"Failed GET {path}"

    # Sandbox item creation + real chmod
    create_item = client.post(
        "/permissions/create",
        data={"relative_path": "lab.txt", "item_type": "file", "content": "test"},
        follow_redirects=True,
    )
    assert create_item.status_code == 200
    assert b"lab.txt" in create_item.data

    chmod_resp = client.post(
        "/permissions/chmod",
        data={"relative_path": "lab.txt", "mode": "640", "current_dir": ""},
        follow_redirects=True,
    )
    assert chmod_resp.status_code == 200
    assert b"0640" in chmod_resp.data

    # Password policy creation
    pol_resp = client.post(
        "/policies/create",
        data={
            "name": "Lab Policy",
            "min_length": "12",
            "max_age_days": "60",
            "min_age_days": "1",
            "warn_days": "7",
            "max_failed_attempts": "4",
            "require_uppercase": "1",
            "require_lowercase": "1",
            "require_digit": "1",
            "require_special": "1",
            "activate": "1",
        },
        follow_redirects=True,
    )
    assert pol_resp.status_code == 200
    assert b"Lab Policy" in pol_resp.data

    # WSL login sync & CSV audit export
    sync_resp = client.post("/monitoring/logins/sync", follow_redirects=True)
    assert sync_resp.status_code == 200

    export_resp = client.get("/monitoring/audits/export")
    assert export_resp.status_code == 200
    assert export_resp.mimetype == "text/csv"
    assert b"actor_username,action,target_type" in export_resp.data

    # Logout
    logout_resp = client.post("/logout", follow_redirects=True)
    assert logout_resp.status_code == 200
    assert b"Sign In" in logout_resp.data


def test_admin_mocked_user_group_and_bulk_routes(
    client_and_app, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, _app = client_and_app

    def fake_run(binary_name, args=(), **_kwargs):
        return CommandResult(
            command_display=f"{binary_name} {' '.join(args)}",
            returncode=0,
            stdout="",
            stderr="",
        )

    monkeypatch.setattr("app.services.user_service.run_linux_command", fake_run)
    monkeypatch.setattr("app.services.password_service.run_linux_command", fake_run)
    monkeypatch.setattr("app.services.group_service.run_linux_command", fake_run)
    uid_counter = iter(range(1090, 1110))
    monkeypatch.setattr("app.services.user_service._lookup_linux_uid", lambda _u: next(uid_counter))
    monkeypatch.setattr("app.services.group_service._lookup_linux_gid", lambda _g: 1090)

    _login(client, "admin", "AdminPass#123")

    grp_resp = client.post(
        "/groups/create",
        data={"group_name": "uapms_lab", "description": "Lab Group"},
        follow_redirects=True,
    )
    assert grp_resp.status_code == 200
    assert b"uapms_lab" in grp_resp.data

    usr_resp = client.post(
        "/users/create",
        data={
            "username": "uapms_student",
            "password": "StudentPass#2026",
            "shell": "/bin/bash",
            "primary_group": "uapms_lab",
        },
        follow_redirects=True,
    )
    assert usr_resp.status_code == 200
    assert b"uapms_student" in usr_resp.data

    bulk_resp = client.post(
        "/users/bulk",
        data={
            "csv_text": (
                "username,password,shell,primary_group\n"
                "uapms_bulk1,BulkPass#2026,/bin/bash,\n"
                "saif,BulkPass#2026,/bin/bash,\n"
            )
        },
        follow_redirects=True,
    )
    assert bulk_resp.status_code == 200
    assert b"uapms_bulk1" in bulk_resp.data
    assert b"partial" in bulk_resp.data

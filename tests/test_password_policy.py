"""Unit tests for password policy, user/group, sandbox permission, and monitoring services."""

from __future__ import annotations

import types
from pathlib import Path

import pytest

from app.database import create_connection
from app.services.audit_service import list_audit_logs
from app.services.group_service import (
    add_user_to_group,
    create_linux_group,
    delete_linux_group,
    list_managed_groups,
    remove_user_from_group,
)
from app.services.linux_command import CommandResult
from app.services.monitoring_service import (
    collect_wsl_login_activity,
    list_login_activities,
    sync_wsl_login_events,
)
from app.services.password_service import (
    PolicyValidationError,
    activate_policy,
    create_policy,
    enforce_password_complexity,
    get_active_policy,
    validate_password_against_policy,
)
from app.services.permission_service import (
    change_file_mode,
    change_file_owner,
    create_sandbox_item,
    list_sandbox_entries,
)
from app.services.safety_guard import SafetyViolationError
from app.services.user_service import (
    bulk_create_users_from_csv,
    create_linux_user,
    delete_linux_user,
    list_managed_users,
    set_linux_user_lock,
)
from scripts.init_db import initialize_database


def _setup_test_db(tmp_path: Path):
    db_path = tmp_path / "uapms_test.db"
    initialize_database(db_path=db_path, admin_username="admin", admin_password="AdminPass#123")
    return create_connection(db_path)


def test_password_complexity_validation_and_policy_switching(tmp_path: Path) -> None:
    conn = _setup_test_db(tmp_path)
    try:
        active = get_active_policy(conn)
        assert active is not None
        assert active["name"] == "Standard Policy"

        assert validate_password_against_policy("short", active)
        assert validate_password_against_policy("nouppercase1!", active)
        assert validate_password_against_policy("NoSpecial123", active)
        assert validate_password_against_policy("ValidPass#2026", active) == []

        with pytest.raises(PolicyValidationError):
            enforce_password_complexity(conn, "weak")

        strict = create_policy(
            conn,
            actor_id=1,
            actor_username="admin",
            name="Strict Lab Policy",
            min_length=14,
            max_age_days=30,
            activate=True,
        )
        assert strict["is_active"] == 1
        assert get_active_policy(conn)["name"] == "Strict Lab Policy"

        with pytest.raises(PolicyValidationError):
            enforce_password_complexity(conn, "ValidPass#1")

        reactivated = activate_policy(
            conn, actor_id=1, actor_username="admin", policy_id=active["id"]
        )
        assert reactivated["name"] == "Standard Policy"
        assert get_active_policy(conn)["id"] == active["id"]
    finally:
        conn.close()


def test_user_and_group_services_with_mocked_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    conn = _setup_test_db(tmp_path)
    executed: list[tuple[str, list[str]]] = []

    def fake_run(binary_name, args=(), **_kwargs):
        executed.append((binary_name, list(args)))
        return CommandResult(
            command_display=f"{binary_name} {' '.join(args)}",
            returncode=0,
            stdout="",
            stderr="",
        )

    monkeypatch.setattr("app.services.user_service.run_linux_command", fake_run)
    monkeypatch.setattr("app.services.password_service.run_linux_command", fake_run)
    monkeypatch.setattr("app.services.group_service.run_linux_command", fake_run)
    monkeypatch.setattr("app.services.user_service._lookup_linux_uid", lambda _u: 1050)
    monkeypatch.setattr("app.services.group_service._lookup_linux_gid", lambda _g: 1050)

    try:
        grp_rec = create_linux_group(
            conn,
            actor_id=1,
            actor_username="admin",
            group_name="uapms_devs",
            description="Test group",
        )
        assert grp_rec["linux_gid"] == 1050

        user_rec = create_linux_user(
            conn,
            actor_id=1,
            actor_username="admin",
            username="uapms_tester",
            password="StrongPass#2026",
            primary_group="uapms_devs",
        )
        assert user_rec["linux_uid"] == 1050
        assert user_rec["status"] == "active"

        add_user_to_group(
            conn,
            actor_id=1,
            actor_username="admin",
            username="uapms_tester",
            group_name="uapms_devs",
        )
        groups = list_managed_groups(conn)
        assert groups[0]["members"] == ["uapms_tester"]

        locked = set_linux_user_lock(
            conn, actor_id=1, actor_username="admin", username="uapms_tester", locked=True
        )
        assert locked["status"] == "locked"

        remove_user_from_group(
            conn,
            actor_id=1,
            actor_username="admin",
            username="uapms_tester",
            group_name="uapms_devs",
        )
        delete_linux_user(
            conn, actor_id=1, actor_username="admin", username="uapms_tester"
        )
        assert list_managed_users(conn) == []

        delete_linux_group(
            conn, actor_id=1, actor_username="admin", group_name="uapms_devs"
        )
        assert list_managed_groups(conn) == []
        assert any(cmd == "chage" for cmd, _ in executed)
    finally:
        conn.close()


def test_bulk_csv_handles_partial_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    conn = _setup_test_db(tmp_path)

    def fake_run(binary_name, args=(), **_kwargs):
        return CommandResult(
            command_display=f"{binary_name} {' '.join(args)}",
            returncode=0,
            stdout="",
            stderr="",
        )

    monkeypatch.setattr("app.services.user_service.run_linux_command", fake_run)
    monkeypatch.setattr("app.services.password_service.run_linux_command", fake_run)
    monkeypatch.setattr("app.services.user_service._lookup_linux_uid", lambda u: 1060 if u.endswith("1") else 1061)

    csv_payload = (
        "username,password,shell,primary_group\n"
        "uapms_user1,StrongPass#2026,/bin/bash,\n"
        "saif,StrongPass#2026,/bin/bash,\n"
        "uapms_user2,weak,/bin/bash,\n"
    )

    try:
        summary = bulk_create_users_from_csv(
            conn,
            actor_id=1,
            actor_username="admin",
            filename="batch.csv",
            csv_text=csv_payload,
        )
        assert summary["total_rows"] == 3
        assert summary["success_count"] == 1
        assert summary["failed_count"] == 2
        assert summary["status"] == "partial"
        assert summary["results"][0]["status"] == "success"
        assert summary["results"][1]["status"] == "failed"
        assert summary["results"][2]["status"] == "failed"
    finally:
        conn.close()


def test_sandbox_permission_service_real_chmod_and_blocks(tmp_path: Path) -> None:
    conn = _setup_test_db(tmp_path)
    sandbox = tmp_path / "sandbox_files"
    sandbox.mkdir()

    try:
        created = create_sandbox_item(
            conn,
            actor_id=1,
            actor_username="admin",
            relative_path="notes.txt",
            content="hello",
            sandbox_root=sandbox,
        )
        assert created["relative_path"] == "notes.txt"

        updated = change_file_mode(
            conn,
            actor_id=1,
            actor_username="admin",
            relative_path="notes.txt",
            mode="640",
            sandbox_root=sandbox,
        )
        assert updated["octal_mode"] == "0640"
        assert len(list_sandbox_entries(sandbox_root=sandbox)) == 1

        with pytest.raises(SafetyViolationError):
            change_file_owner(
                conn,
                actor_id=1,
                actor_username="admin",
                relative_path="notes.txt",
                owner="root",
                sandbox_root=sandbox,
            )

        with pytest.raises(SafetyViolationError):
            change_file_mode(
                conn,
                actor_id=1,
                actor_username="admin",
                relative_path="../escape.txt",
                mode="644",
                sandbox_root=sandbox,
            )

        logs = list_audit_logs(conn, target_type="sandbox_file")
        assert any(entry["status"] == "blocked" for entry in logs)
    finally:
        conn.close()


def test_monitoring_service_reads_real_wsl_and_syncs(tmp_path: Path) -> None:
    conn = _setup_test_db(tmp_path)
    try:
        live_events = collect_wsl_login_activity(limit=10)
        assert isinstance(live_events, list)

        inserted_first = sync_wsl_login_events(conn, limit=10)
        inserted_second = sync_wsl_login_events(conn, limit=10)
        assert inserted_first >= 0
        assert inserted_second == 0

        stored = list_login_activities(conn, source_type="linux_wsl")
        assert len(stored) == inserted_first
    finally:
        conn.close()


def test_create_linux_user_rolls_back_on_password_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    conn = _setup_test_db(tmp_path)
    calls: list[tuple[str, list[str]]] = []

    def fake_user_cmd(binary_name, args=(), **_kwargs):
        calls.append((binary_name, list(args)))
        return CommandResult(command_display=binary_name, returncode=0, stdout="", stderr="")

    def fake_pw_cmd(binary_name, args=(), **_kwargs):
        calls.append((binary_name, list(args)))
        return CommandResult(
            command_display=binary_name, returncode=1, stdout="", stderr="chpasswd failed"
        )

    monkeypatch.setattr("app.services.user_service.run_linux_command", fake_user_cmd)
    monkeypatch.setattr("app.services.password_service.run_linux_command", fake_pw_cmd)
    monkeypatch.setattr("app.services.user_service._lookup_linux_uid", lambda _u: 1099)

    try:
        with pytest.raises(RuntimeError, match="chpasswd failed"):
            create_linux_user(
                conn,
                actor_id=1,
                actor_username="admin",
                username="uapms_rollback",
                password="StrongPass#2026",
            )
        assert ("userdel", ["-r", "uapms_rollback"]) in calls
        assert list_managed_users(conn) == []
    finally:
        conn.close()

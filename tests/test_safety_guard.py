"""Unit tests for safety guardrails, secure command wrapper, auth, and audit services."""

from __future__ import annotations

import os
import pwd
import types
from pathlib import Path

import pytest

from app.database import create_connection
from app.services.audit_service import list_audit_logs
from app.services.auth_service import (
    AuthenticationError,
    authenticate_user,
    change_app_user_password,
    get_user_permissions,
    user_has_permission,
)
from app.services.linux_command import run_linux_command
from app.services.safety_guard import (
    SafetyViolationError,
    validate_octal_mode,
    validate_sandbox_path,
    validate_shell,
    validate_test_groupname,
    validate_test_username,
)
from scripts.init_db import initialize_database


@pytest.mark.parametrize(
    "username",
    ["root", "saif", "ubuntu", "www-data", "sudo", "daemon", "alice", "../bad", "uapms_!"],
)
def test_validate_test_username_rejects_protected_or_invalid(username: str) -> None:
    with pytest.raises(SafetyViolationError):
        validate_test_username(username)


def test_validate_test_username_rejects_current_os_user() -> None:
    current_user = pwd.getpwuid(os.getuid()).pw_name
    with pytest.raises(SafetyViolationError):
        validate_test_username(current_user)


def test_validate_test_username_and_groupname_accept_valid_prefixed() -> None:
    assert validate_test_username("uapms_student1") == "uapms_student1"
    assert validate_test_groupname("uapms_lab_group") == "uapms_lab_group"


def test_validate_test_groupname_rejects_non_prefixed() -> None:
    with pytest.raises(SafetyViolationError):
        validate_test_groupname("sudo")
    with pytest.raises(SafetyViolationError):
        validate_test_groupname("developers")


def test_blocks_existing_low_uid_and_gid(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "app.services.safety_guard.pwd.getpwnam",
        lambda _name: types.SimpleNamespace(pw_uid=500),
    )
    with pytest.raises(SafetyViolationError):
        validate_test_username("uapms_lowuid")

    monkeypatch.setattr(
        "app.services.safety_guard.grp.getgrnam",
        lambda _name: types.SimpleNamespace(gr_gid=999),
    )
    with pytest.raises(SafetyViolationError):
        validate_test_groupname("uapms_lowgid")


def test_validate_shell() -> None:
    assert validate_shell("/bin/bash") == "/bin/bash"
    assert validate_shell("/usr/sbin/nologin") == "/usr/sbin/nologin"
    with pytest.raises(SafetyViolationError):
        validate_shell("/bin/zsh")


def test_validate_sandbox_path_containment(tmp_path: Path) -> None:
    sandbox = tmp_path / "sandbox_files"
    sandbox.mkdir()
    inside_file = sandbox / "sub" / "demo.txt"
    inside_file.parent.mkdir()
    inside_file.write_text("ok", encoding="utf-8")

    outside_file = tmp_path / "secret.txt"
    outside_file.write_text("nope", encoding="utf-8")

    symlink_escape = sandbox / "escape_link"
    symlink_escape.symlink_to(outside_file)

    assert validate_sandbox_path("sub/demo.txt", sandbox_root=sandbox) == inside_file.resolve()

    with pytest.raises(SafetyViolationError):
        validate_sandbox_path(sandbox, sandbox_root=sandbox)

    with pytest.raises(SafetyViolationError):
        validate_sandbox_path("../secret.txt", sandbox_root=sandbox)

    with pytest.raises(SafetyViolationError):
        validate_sandbox_path("/etc/passwd", sandbox_root=sandbox)

    with pytest.raises(SafetyViolationError):
        validate_sandbox_path("escape_link", sandbox_root=sandbox)


def test_validate_octal_mode() -> None:
    assert validate_octal_mode("644") == "0644"
    assert validate_octal_mode("0750") == "0750"
    for bad in ("4755", "2755", "1777", "999", "rwxr-xr-x", ""):
        with pytest.raises(SafetyViolationError):
            validate_octal_mode(bad)


def test_linux_command_rejects_unlisted_binary() -> None:
    with pytest.raises(SafetyViolationError):
        run_linux_command("rm", ["-rf", "/"])


def test_linux_command_uses_shell_false_and_hides_stdin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return types.SimpleNamespace(returncode=0, stdout="ok", stderr="")

    monkeypatch.setattr("app.services.linux_command.resolve_binary", lambda name: f"/usr/sbin/{name}")
    monkeypatch.setattr("app.services.linux_command.subprocess.run", fake_run)

    result = run_linux_command(
        "chpasswd",
        use_sudo=True,
        stdin_text="uapms_demo:Secret#123",
    )
    assert result.success
    assert captured["kwargs"]["shell"] is False
    assert captured["kwargs"]["input"] == "uapms_demo:Secret#123"
    assert captured["cmd"][1:3] == ["-n", "/usr/sbin/chpasswd"]
    assert "Secret#123" not in result.command_display


def test_auth_service_login_lockout_password_change_and_audit(tmp_path: Path) -> None:
    db_path = tmp_path / "test_uapms.db"
    initialize_database(db_path=db_path, admin_username="admin", admin_password="InitPass#123")

    conn = create_connection(db_path)
    try:
        user = authenticate_user(
            conn,
            "admin",
            "InitPass#123",
            ip_address="127.0.0.1",
            user_agent="pytest",
        )
        assert user["username"] == "admin"
        assert user["role_name"] == "admin"
        assert "password_hash" not in user
        assert "users.create" in get_user_permissions(conn, user["id"])
        assert user_has_permission(conn, user["id"], "audit.read")

        change_app_user_password(
            conn,
            user_id=user["id"],
            current_password="InitPass#123",
            new_password="NewStrongPass#456",
            ip_address="127.0.0.1",
        )

        # Verify 5 failed logins trigger lockout per seeded Standard Policy
        for _ in range(5):
            with pytest.raises(AuthenticationError):
                authenticate_user(conn, "admin", "WrongPass!", ip_address="127.0.0.1")

        with pytest.raises(AuthenticationError, match="locked"):
            authenticate_user(conn, "admin", "NewStrongPass#456", ip_address="127.0.0.1")

        logs = list_audit_logs(conn, target_type="app_user")
        assert any(entry["action"] == "change_app_password" for entry in logs)
        assert any(entry["status"] == "blocked" for entry in logs)
    finally:
        conn.close()


def test_linux_command_reports_sudoers_setup_hint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("app.services.linux_command.resolve_binary", lambda _n: "/usr/sbin/useradd")
    monkeypatch.setattr(
        "app.services.linux_command.subprocess.run",
        lambda *_a, **_kw: types.SimpleNamespace(
            returncode=1, stdout="", stderr="sudo: a password is required"
        ),
    )

    res = run_linux_command("useradd", ["-m", "uapms_demo"], use_sudo=True)
    assert not res.success
    assert "/etc/sudoers.d/uapms" in res.stderr

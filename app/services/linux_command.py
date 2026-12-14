"""Secure subprocess wrapper for allowlisted Ubuntu WSL system commands."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from flask import current_app, has_app_context

from app.config import Config
from app.services.safety_guard import SafetyViolationError, ensure_non_root_process

# Explicit allowlist of permitted Linux binaries and their canonical paths.
ALLOWED_BINARIES: dict[str, tuple[str, ...]] = {
    "useradd": ("/usr/sbin/useradd", "/sbin/useradd"),
    "usermod": ("/usr/sbin/usermod", "/sbin/usermod"),
    "userdel": ("/usr/sbin/userdel", "/sbin/userdel"),
    "groupadd": ("/usr/sbin/groupadd", "/sbin/groupadd"),
    "groupdel": ("/usr/sbin/groupdel", "/sbin/groupdel"),
    "gpasswd": ("/usr/bin/gpasswd", "/bin/gpasswd"),
    "chage": ("/usr/bin/chage", "/bin/chage"),
    "chpasswd": ("/usr/sbin/chpasswd", "/sbin/chpasswd"),
    "passwd": ("/usr/bin/passwd", "/bin/passwd"),
    "chmod": ("/usr/bin/chmod", "/bin/chmod"),
    "chown": ("/usr/bin/chown", "/bin/chown"),
    "chgrp": ("/usr/bin/chgrp", "/bin/chgrp"),
    "last": ("/usr/bin/last", "/bin/last"),
    "lastlog": ("/usr/bin/lastlog", "/bin/lastlog"),
    "who": ("/usr/bin/who", "/bin/who"),
    "w": ("/usr/bin/w", "/bin/w"),
    "id": ("/usr/bin/id", "/bin/id"),
    "getent": ("/usr/bin/getent", "/bin/getent"),
}

PRIVILEGED_BINARIES: frozenset[str] = frozenset(
    {
        "useradd",
        "usermod",
        "userdel",
        "groupadd",
        "groupdel",
        "gpasswd",
        "chage",
        "chpasswd",
        "passwd",
        "chown",
        "chgrp",
        "chmod",
    }
)


@dataclass(frozen=True)
class CommandResult:
    """Structured result of an executed Linux command."""

    command_display: str
    returncode: int
    stdout: str
    stderr: str

    @property
    def success(self) -> bool:
        return self.returncode == 0


def _use_sudo_by_default() -> bool:
    if has_app_context() and "USE_SUDO" in current_app.config:
        return bool(current_app.config["USE_SUDO"])
    return bool(Config.USE_SUDO)


def resolve_binary(binary_name: str) -> str:
    """Resolve an allowlisted Linux binary name to an existing executable path."""
    if binary_name not in ALLOWED_BINARIES:
        raise SafetyViolationError(
            f"Command '{binary_name}' is not in the UAPMS command allowlist."
        )

    for candidate in ALLOWED_BINARIES[binary_name]:
        if Path(candidate).is_file():
            return candidate

    discovered = shutil.which(binary_name)
    if discovered:
        return discovered

    raise FileNotFoundError(
        f"Allowlisted Linux binary '{binary_name}' was not found on this system."
    )


def _validate_args(args: Sequence[str]) -> list[str]:
    validated: list[str] = []
    for arg in args:
        if not isinstance(arg, str):
            raise SafetyViolationError("All command arguments must be strings.")
        if "\x00" in arg:
            raise SafetyViolationError("NUL bytes are not allowed in command arguments.")
        validated.append(arg)
    return validated


def run_linux_command(
    binary_name: str,
    args: Sequence[str] = (),
    *,
    use_sudo: bool | None = None,
    stdin_text: str | None = None,
    timeout: int = 15,
) -> CommandResult:
    """Execute an allowlisted Linux command securely with shell=False.

    Never passes stdin_text on the command line or includes it in command_display.
    """
    ensure_non_root_process()
    binary_path = resolve_binary(binary_name)
    safe_args = _validate_args(args)

    should_sudo = (
        _use_sudo_by_default() if use_sudo is None else bool(use_sudo)
    ) and (binary_name in PRIVILEGED_BINARIES)

    cmd: list[str] = []
    if should_sudo:
        sudo_path = shutil.which("sudo") or "/usr/bin/sudo"
        cmd.extend([sudo_path, "-n"])
    cmd.append(binary_path)
    cmd.extend(safe_args)

    completed = subprocess.run(
        cmd,
        shell=False,
        input=stdin_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )

    stderr = completed.stderr.strip()
    if completed.returncode != 0:
        lower_err = stderr.lower()
        if should_sudo and (
            "a password is required" in lower_err
            or "interactive authentication is required" in lower_err
            or "not allowed to execute" in lower_err
        ):
            stderr = (
                f"{stderr} — Sudoers rule missing. Install config/sudoers_uapms.example "
                "to /etc/sudoers.d/uapms with mode 0440 (sudo visudo -cf /etc/sudoers.d/uapms)."
            )
        elif not should_sudo and binary_name in PRIVILEGED_BINARIES and "permission denied" in lower_err:
            stderr = (
                f"{stderr} — Enable UAPMS_USE_SUDO=true in .env and configure /etc/sudoers.d/uapms."
            )

    return CommandResult(
        command_display=" ".join(cmd),
        returncode=completed.returncode,
        stdout=completed.stdout.strip(),
        stderr=stderr,
    )

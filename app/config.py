"""Application configuration for User Account & Permission Management System."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


class Config:
    """Default configuration for the UAPMS Flask application."""

    SECRET_KEY: str = os.environ.get("SECRET_KEY", "dev-only-change-before-production")
    DATABASE_PATH: Path = Path(
        os.environ.get("DATABASE_PATH", str(BASE_DIR / "data" / "uapms.db"))
    )
    SANDBOX_ROOT: Path = Path(
        os.environ.get("SANDBOX_ROOT", str(BASE_DIR / "sandbox_files"))
    ).resolve()

    # Dedicated prefix for all Linux test users and groups managed by UAPMS
    TEST_ACCOUNT_PREFIX: str = os.environ.get("TEST_ACCOUNT_PREFIX", "uapms_")
    MIN_MANAGED_UID: int = int(os.environ.get("MIN_MANAGED_UID", "1000"))
    MIN_MANAGED_GID: int = int(os.environ.get("MIN_MANAGED_GID", "1000"))

    # Never allow operations on system or personal accounts
    PROTECTED_ACCOUNTS: frozenset[str] = frozenset(
        {
            "root",
            "daemon",
            "bin",
            "sys",
            "sync",
            "games",
            "man",
            "lp",
            "mail",
            "news",
            "uucp",
            "proxy",
            "www-data",
            "backup",
            "list",
            "irc",
            "nobody",
            "systemd-network",
            "systemd-resolve",
            "messagebus",
            "syslog",
            "ubuntu",
            "saif",
            "sudo",
            "adm",
            "wheel",
            "shadow",
        }
    )

    ALLOWED_SHELLS: tuple[str, ...] = (
        "/bin/bash",
        "/bin/sh",
        "/usr/sbin/nologin",
        "/bin/false",
    )

    # Set UAPMS_USE_SUDO=true in .env once /etc/sudoers.d/uapms is configured
    USE_SUDO: bool = os.environ.get("UAPMS_USE_SUDO", "false").lower() in {
        "1",
        "true",
        "yes",
    }

    SESSION_COOKIE_HTTPONLY: bool = True
    SESSION_COOKIE_SAMESITE: str = "Lax"
    MAX_CONTENT_LENGTH: int = 2 * 1024 * 1024  # 2 MB CSV upload limit


class TestConfig(Config):
    """Configuration overrides for automated tests."""

    TESTING: bool = True
    SECRET_KEY: str = "test-secret-key"
    USE_SUDO: bool = False

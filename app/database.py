"""SQLite database connection, initialization, and Flask lifecycle helpers."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

from flask import Flask, current_app, g, has_app_context

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = BASE_DIR / "data" / "uapms.db"
SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


def get_db_path() -> Path:
    """Resolve the configured SQLite database file path."""
    if has_app_context() and current_app.config.get("DATABASE_PATH"):
        return Path(current_app.config["DATABASE_PATH"])
    env_path = os.environ.get("DATABASE_PATH")
    if env_path:
        return Path(env_path)
    return DEFAULT_DB_PATH


def create_connection(db_path: Path | str | None = None) -> sqlite3.Connection:
    """Open a SQLite connection with Row factory and foreign-key enforcement."""
    resolved_path = Path(db_path) if db_path is not None else get_db_path()
    resolved_path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(resolved_path, detect_types=sqlite3.PARSE_DECLTYPES)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    return conn


def get_db() -> sqlite3.Connection:
    """Return a request-scoped SQLite connection for the active Flask context."""
    if "_db" not in g:
        g._db = create_connection()
    return g._db


def close_db(_error: BaseException | None = None) -> None:
    """Close the request-scoped SQLite connection if present."""
    conn: sqlite3.Connection | None = g.pop("_db", None)
    if conn is not None:
        conn.close()


def init_db(db_path: Path | str | None = None) -> Path:
    """Create database tables and indexes from schema.sql."""
    resolved_path = Path(db_path) if db_path is not None else get_db_path()
    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")

    conn = create_connection(resolved_path)
    try:
        conn.executescript(schema_sql)
        conn.commit()
    finally:
        conn.close()

    return resolved_path


def init_app(app: Flask) -> None:
    """Register database teardown hooks with a Flask application."""
    app.teardown_appcontext(close_db)

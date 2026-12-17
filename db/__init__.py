"""Database helpers shared by every Mirage phase.

    from db import open_db
    conn = open_db()                 # data/mirage.db, schema applied, WAL + FK enforcement on
    conn = open_db(":memory:")       # throwaway database for tests

Every connection must run with ``PRAGMA foreign_keys = ON`` (it is per-connection in SQLite),
so always obtain connections through :func:`connect` / :func:`open_db`.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Union

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = Path(__file__).resolve().with_name("schema.sql")
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "mirage.db"
SCHEMA_VERSION = 1

PathLike = Union[str, Path]


def schema_sql() -> str:
    """Return the full text of db/schema.sql."""
    return SCHEMA_PATH.read_text(encoding="utf-8")


def _is_memory(db_path: PathLike) -> bool:
    text = str(db_path)
    return text == ":memory:" or text.startswith("file::memory:")


def connect(
    db_path: PathLike = DEFAULT_DB_PATH,
    *,
    timeout: float = 30.0,
    check_same_thread: bool = False,
) -> sqlite3.Connection:
    """Open a SQLite connection with Mirage's mandatory pragmas applied."""
    memory = _is_memory(db_path)
    if not memory:
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=timeout, check_same_thread=check_same_thread)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute(f"PRAGMA busy_timeout = {int(timeout * 1000)}")
    if not memory:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    """Apply db/schema.sql (idempotent)."""
    conn.executescript(schema_sql())
    conn.execute("PRAGMA foreign_keys = ON")  # executescript may have reset nothing, but be explicit
    conn.commit()


def open_db(db_path: PathLike = DEFAULT_DB_PATH, *, init: bool = True) -> sqlite3.Connection:
    """connect() + init_db() in one call."""
    conn = connect(db_path)
    if init:
        init_db(conn)
    return conn

"""Small state/fixture helpers shared by Gate, Scoreboard, and lab tests."""
from __future__ import annotations

from typing import Any

from flask.sessions import SecureCookieSessionInterface


def connect(module: Any):
    """Open a DB connection using whichever helper the app exposes."""
    if hasattr(module, "sdb"):
        return module.sdb()
    if hasattr(module, "get_db"):
        return module.get_db()
    if hasattr(module, "db"):
        return module.db()
    raise AttributeError(f"{module!r} has no sdb()/get_db()/db() helper")


def count_rows(module: Any, table: str) -> int:
    conn = connect(module)
    try:
        return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    finally:
        conn.close()


def fetch_one(module: Any, sql: str, params: tuple = ()):
    conn = connect(module)
    try:
        return conn.execute(sql, params).fetchone()
    finally:
        conn.close()


def fetch_all(module: Any, sql: str, params: tuple = ()):
    conn = connect(module)
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def execute(module: Any, sql: str, params: tuple = ()) -> None:
    conn = connect(module)
    try:
        conn.execute(sql, params)
        conn.commit()
    finally:
        conn.close()


def forge_flask_session(app, data: dict) -> str:
    """Return a signed Flask session cookie value for the given app."""
    serializer = SecureCookieSessionInterface().get_signing_serializer(app)
    return serializer.dumps(data)

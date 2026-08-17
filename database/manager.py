"""
CipherSafe — Database Manager
=============================
Thread-safe SQLite CRUD layer.
"""
import sqlite3
import threading
import datetime
from pathlib import Path
from typing import Optional

from config.settings import Config

_local = threading.local()

def _get_conn() -> sqlite3.Connection:
    if not hasattr(_local, "conn") or _local.conn is None:
        conn = sqlite3.connect(
            str(Config.DB_PATH),
            check_same_thread=False,
            detect_types=sqlite3.PARSE_DECLTYPES,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        _local.conn = conn
    return _local.conn


class DatabaseManager:
    @classmethod
    def init(cls):
        conn = _get_conn()
        with conn:
            conn.execute("""
            CREATE TABLE IF NOT EXISTS vault (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                username TEXT,
                encrypted_password TEXT NOT NULL,
                url TEXT,
                notes TEXT,
                strength_score INTEGER DEFAULT 0,
                breach_count INTEGER DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """)
            conn.execute("""
            CREATE TABLE IF NOT EXISTS master (
                id INTEGER PRIMARY KEY,
                salt TEXT NOT NULL,
                verifier TEXT NOT NULL
            )
            """)

    # --- Master Password Auth ---
    @classmethod
    def set_master(cls, salt_b64: str, verifier_b64: str):
        conn = _get_conn()
        with conn:
            conn.execute("DELETE FROM master")
            conn.execute("INSERT INTO master (id, salt, verifier) VALUES (1, ?, ?)", (salt_b64, verifier_b64))

    @classmethod
    def get_master(cls) -> Optional[dict]:
        conn = _get_conn()
        row = conn.execute("SELECT * FROM master WHERE id=1").fetchone()
        return dict(row) if row else None

    # --- Vault Operations ---
    @classmethod
    def add_entry(cls, title: str, username: str, enc_pwd: str, url: str, notes: str, strength: int, breach: int) -> int:
        conn = _get_conn()
        now = datetime.datetime.utcnow().isoformat() + "Z"
        with conn:
            cur = conn.execute(
                """INSERT INTO vault (title, username, encrypted_password, url, notes, strength_score, breach_count, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (title, username, enc_pwd, url, notes, strength, breach, now, now)
            )
        return cur.lastrowid

    @classmethod
    def get_entries(cls) -> list:
        conn = _get_conn()
        rows = conn.execute("SELECT * FROM vault ORDER BY title ASC").fetchall()
        return [dict(r) for r in rows]
        
    @classmethod
    def get_entry(cls, entry_id: int) -> Optional[dict]:
        conn = _get_conn()
        row = conn.execute("SELECT * FROM vault WHERE id=?", (entry_id,)).fetchone()
        return dict(row) if row else None

    @classmethod
    def update_entry(cls, entry_id: int, title: str, username: str, enc_pwd: str, url: str, notes: str, strength: int, breach: int):
        conn = _get_conn()
        now = datetime.datetime.utcnow().isoformat() + "Z"
        with conn:
            conn.execute(
                """UPDATE vault SET title=?, username=?, encrypted_password=?, url=?, notes=?, strength_score=?, breach_count=?, updated_at=?
                   WHERE id=?""",
                (title, username, enc_pwd, url, notes, strength, breach, now, entry_id)
            )

    @classmethod
    def delete_entry(cls, entry_id: int) -> bool:
        conn = _get_conn()
        with conn:
            cur = conn.execute("DELETE FROM vault WHERE id=?", (entry_id,))
        return cur.rowcount > 0

    @classmethod
    def update_breach_count(cls, entry_id: int, breach_count: int):
        conn = _get_conn()
        with conn:
            conn.execute("UPDATE vault SET breach_count=? WHERE id=?", (breach_count, entry_id))
            
    @classmethod
    def get_stats(cls) -> dict:
        conn = _get_conn()
        total = conn.execute("SELECT COUNT(*) FROM vault").fetchone()[0]
        breached = conn.execute("SELECT COUNT(*) FROM vault WHERE breach_count > 0").fetchone()[0]
        weak = conn.execute("SELECT COUNT(*) FROM vault WHERE strength_score < 3").fetchone()[0]
        return {"total": total, "breached": breached, "weak": weak}

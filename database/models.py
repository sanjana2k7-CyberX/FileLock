"""SQLite database schema and helpers for operation history and app settings.

Passwords, raw encryption keys, and file contents are never stored here.
"""

import os
import sqlite3
from datetime import datetime


def _connect(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def _now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def init_db(db_path: str, default_output_path: str = ""):
    """Create database tables if they do not already exist."""
    db_dir = os.path.dirname(db_path)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)

    with _connect(db_path) as conn:
        # Optional user table (kept for multi-user expansion)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username VARCHAR(100) NOT NULL UNIQUE,
                email VARCHAR(150) NOT NULL UNIQUE,
                password_hash VARCHAR(255) NOT NULL,
                created_at DATETIME NOT NULL
            )
            """
        )

        # Main activity history table
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS file_operations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                original_filename VARCHAR(255) NOT NULL,
                encrypted_filename VARCHAR(255),
                output_filename VARCHAR(255),
                stored_filename VARCHAR(255),
                operation_type VARCHAR(20) NOT NULL,
                algorithm VARCHAR(50) NOT NULL,
                file_size BIGINT NOT NULL DEFAULT 0,
                operation_status VARCHAR(30) NOT NULL,
                notes VARCHAR(255),
                created_at DATETIME NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE SET NULL
            )
            """
        )

        # Basic application settings table
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS application_settings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                default_output_path TEXT,
                theme VARCHAR(20) NOT NULL DEFAULT 'Light',
                created_at DATETIME NOT NULL,
                updated_at DATETIME NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE SET NULL
            )
            """
        )

        existing = conn.execute("SELECT COUNT(*) FROM application_settings").fetchone()[0]
        if existing == 0:
            now = _now_str()
            conn.execute(
                """
                INSERT INTO application_settings (user_id, default_output_path, theme, created_at, updated_at)
                VALUES (NULL, ?, 'Light', ?, ?)
                """,
                (default_output_path, now, now),
            )
        conn.commit()


def record_operation(
    db_path: str,
    original_filename: str,
    operation_type: str,
    algorithm: str,
    file_size: int,
    operation_status: str,
    encrypted_filename: str = None,
    output_filename: str = None,
    stored_filename: str = None,
    notes: str = None,
    user_id: int = None,
) -> int:
    """Insert a new encryption/decryption activity log row and return its id."""
    with _connect(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO file_operations (
                user_id,
                original_filename,
                encrypted_filename,
                output_filename,
                stored_filename,
                operation_type,
                algorithm,
                file_size,
                operation_status,
                notes,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                original_filename,
                encrypted_filename,
                output_filename,
                stored_filename,
                operation_type,
                algorithm,
                file_size,
                operation_status,
                notes,
                _now_str(),
            ),
        )
        conn.commit()
        return cur.lastrowid


def get_operations(db_path: str, limit: int = None, filter_type: str = None):
    """Fetch activity records ordered newest first."""
    query = "SELECT * FROM file_operations"
    params = []

    if filter_type in ("Encrypt", "Decrypt"):
        query += " WHERE operation_type = ?"
        params.append(filter_type)
    elif filter_type == "Failed":
        query += " WHERE operation_status = ?"
        params.append("Failed")

    query += " ORDER BY id DESC"
    if limit is not None:
        query += " LIMIT ?"
        params.append(int(limit))

    with _connect(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]


def get_operation_by_id(db_path: str, op_id: int):
    """Return a single operation row as a dict, or None if not found."""
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM file_operations WHERE id = ?",
            (op_id,),
        ).fetchone()
        return dict(row) if row else None


def get_dashboard_stats(db_path: str) -> dict:
    """Compute summary counts for the dashboard."""
    with _connect(db_path) as conn:
        encrypted = conn.execute(
            "SELECT COUNT(*) FROM file_operations WHERE operation_type = 'Encrypt' AND operation_status = 'Success'"
        ).fetchone()[0]
        decrypted = conn.execute(
            "SELECT COUNT(*) FROM file_operations WHERE operation_type = 'Decrypt' AND operation_status = 'Success'"
        ).fetchone()[0]
        failed = conn.execute(
            "SELECT COUNT(*) FROM file_operations WHERE operation_status = 'Failed'"
        ).fetchone()[0]

    return {
        "encrypted_count": encrypted,
        "decrypted_count": decrypted,
        "failed_count": failed,
    }


def clear_history(db_path: str):
    """Delete all rows from file_operations (does not delete files on disk)."""
    with _connect(db_path) as conn:
        conn.execute("DELETE FROM file_operations")
        conn.commit()

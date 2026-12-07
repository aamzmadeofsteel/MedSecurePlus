from __future__ import annotations

import hmac
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256

import config
import key_manager


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def init_db() -> None:
    key_manager.ensure_dirs()
    with get_connection() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                full_name TEXT NOT NULL,
                department TEXT NOT NULL,
                role TEXT NOT NULL,
                public_key_pem TEXT,
                key_fingerprint TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS transfers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_id INTEGER NOT NULL,
                receiver_id INTEGER NOT NULL,
                document_name TEXT NOT NULL,
                original_filename TEXT NOT NULL,
                file_hash TEXT NOT NULL,
                transfer_mode TEXT NOT NULL,
                transfer_status TEXT NOT NULL,
                integrity_verified INTEGER,
                signature_valid INTEGER,
                file_size INTEGER NOT NULL,
                transfer_time_ms REAL,
                error_message TEXT,
                created_at TEXT NOT NULL,
                completed_at TEXT,
                category TEXT,
                fhir_resource_id TEXT,
                FOREIGN KEY (sender_id) REFERENCES users(id),
                FOREIGN KEY (receiver_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                username TEXT,
                action TEXT NOT NULL,
                details TEXT,
                ip_address TEXT,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                prev_hash TEXT,
                entry_hash TEXT,
                FOREIGN KEY (user_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS transfer_files (
                transfer_id INTEGER PRIMARY KEY,
                stored_path TEXT NOT NULL,
                nonce BLOB,
                wrapped_key BLOB,
                signature BLOB,
                FOREIGN KEY (transfer_id) REFERENCES transfers(id)
            );

            CREATE TABLE IF NOT EXISTS fhir_resources (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                resource_type TEXT NOT NULL,
                resource_id TEXT NOT NULL,
                body TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(resource_type, resource_id)
            );
            """
        )


@contextmanager
def get_connection():
    conn = sqlite3.connect(config.DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def create_user(
    username: str,
    password_hash: str,
    full_name: str,
    department: str,
    role: str,
) -> int:
    with get_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO users (username, password_hash, full_name, department, role, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (username, password_hash, full_name, department, role, _utcnow()),
        )
        return cursor.lastrowid


def set_user_keys(user_id: int, public_key_pem: str, fingerprint: str) -> None:
    with get_connection() as conn:
        conn.execute(
            "UPDATE users SET public_key_pem = ?, key_fingerprint = ? WHERE id = ?",
            (public_key_pem, fingerprint, user_id),
        )


def get_user_by_username(username: str):
    with get_connection() as conn:
        return conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()


def get_user_by_id(user_id: int):
    with get_connection() as conn:
        return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def list_users():
    with get_connection() as conn:
        return conn.execute(
            "SELECT id, username, full_name, department, role, key_fingerprint, created_at FROM users ORDER BY username"
        ).fetchall()


def list_users_except(user_id: int):
    with get_connection() as conn:
        return conn.execute(
            """
            SELECT id, username, full_name, department, role, public_key_pem
            FROM users
            WHERE id != ?
            ORDER BY username
            """,
            (user_id,),
        ).fetchall()


def update_user_role(user_id: int, role: str) -> None:
    with get_connection() as conn:
        conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))


def create_transfer(
    sender_id: int,
    receiver_id: int,
    document_name: str,
    original_filename: str,
    file_hash: str,
    transfer_mode: str,
    file_size: int,
    transfer_time_ms: float,
    category: str,
) -> int:
    with get_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO transfers (
                sender_id, receiver_id, document_name, original_filename,
                file_hash, transfer_mode, transfer_status, integrity_verified,
                file_size, transfer_time_ms, created_at, category
            )
            VALUES (?, ?, ?, ?, ?, ?, 'pending', NULL, ?, ?, ?, ?)
            """,
            (
                sender_id,
                receiver_id,
                document_name,
                original_filename,
                file_hash,
                transfer_mode,
                file_size,
                transfer_time_ms,
                _utcnow(),
                category,
            ),
        )
        return cursor.lastrowid


def save_transfer_file(
    transfer_id: int,
    stored_path: str,
    nonce: bytes | None,
    wrapped_key: bytes | None,
    signature: bytes | None,
) -> None:
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO transfer_files (transfer_id, stored_path, nonce, wrapped_key, signature)
            VALUES (?, ?, ?, ?, ?)
            """,
            (transfer_id, stored_path, nonce, wrapped_key, signature),
        )


def update_transfer_status(
    transfer_id: int,
    status: str,
    integrity_verified: bool | None = None,
    error_message: str | None = None,
    signature_valid: bool | None = None,
    fhir_resource_id: str | None = None,
) -> None:
    with get_connection() as conn:
        conn.execute(
            """
            UPDATE transfers
            SET transfer_status = ?,
                integrity_verified = COALESCE(?, integrity_verified),
                signature_valid = COALESCE(?, signature_valid),
                error_message = ?,
                fhir_resource_id = COALESCE(?, fhir_resource_id),
                completed_at = ?
            WHERE id = ?
            """,
            (
                status,
                None if integrity_verified is None else int(integrity_verified),
                None if signature_valid is None else int(signature_valid),
                error_message,
                fhir_resource_id,
                _utcnow(),
                transfer_id,
            ),
        )


def get_transfer(transfer_id: int):
    with get_connection() as conn:
        return conn.execute(
            """
            SELECT t.*,
                   s.username AS sender_username,
                   s.full_name AS sender_name,
                   s.public_key_pem AS sender_public_key,
                   r.username AS receiver_username,
                   r.full_name AS receiver_name,
                   tf.stored_path,
                   tf.nonce,
                   tf.wrapped_key,
                   tf.signature
            FROM transfers t
            JOIN users s ON s.id = t.sender_id
            JOIN users r ON r.id = t.receiver_id
            LEFT JOIN transfer_files tf ON tf.transfer_id = t.id
            WHERE t.id = ?
            """,
            (transfer_id,),
        ).fetchone()


def get_inbox(user_id: int):
    with get_connection() as conn:
        return conn.execute(
            """
            SELECT t.*, s.username AS sender_username, s.full_name AS sender_name
            FROM transfers t
            JOIN users s ON s.id = t.sender_id
            WHERE t.receiver_id = ?
            ORDER BY t.created_at DESC
            """,
            (user_id,),
        ).fetchall()


def get_sent_transfers(user_id: int):
    with get_connection() as conn:
        return conn.execute(
            """
            SELECT t.*, r.username AS receiver_username, r.full_name AS receiver_name
            FROM transfers t
            JOIN users r ON r.id = t.receiver_id
            WHERE t.sender_id = ?
            ORDER BY t.created_at DESC
            """,
            (user_id,),
        ).fetchall()


def get_documents(user_id: int, category: str | None = None, search: str | None = None):
    query = """
        SELECT t.*, s.username AS sender_username, s.full_name AS sender_name
        FROM transfers t
        JOIN users s ON s.id = t.sender_id
        WHERE t.receiver_id = ? AND t.transfer_status = 'received'
    """
    params: list = [user_id]
    if category and category != "all":
        query += " AND t.category = ?"
        params.append(category)
    if search:
        query += " AND (t.document_name LIKE ? OR t.original_filename LIKE ?)"
        params.extend([f"%{search}%", f"%{search}%"])
    query += " ORDER BY t.created_at DESC"
    with get_connection() as conn:
        return conn.execute(query, params).fetchall()


def storage_bytes(user_id: int) -> int:
    with get_connection() as conn:
        row = conn.execute(
            "SELECT COALESCE(SUM(file_size), 0) AS total FROM transfers WHERE receiver_id = ? AND transfer_status = 'received'",
            (user_id,),
        ).fetchone()
        return int(row["total"])


def latest_audit_hash() -> str:
    with get_connection() as conn:
        row = conn.execute("SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
        return row["entry_hash"] if row else "GENESIS"


def add_audit_log(
    user_id: int | None,
    username: str | None,
    action: str,
    details: str,
    ip_address: str,
    status: str,
) -> None:
    created = _utcnow()
    prev_hash = latest_audit_hash()
    canonical = "|".join(
        [
            str(user_id or ""),
            username or "",
            action,
            details or "",
            ip_address or "",
            status,
            created,
            prev_hash,
        ]
    )
    audit_key = key_manager.load_or_create_audit_key()
    entry_hash = hmac.new(audit_key, canonical.encode(), sha256).hexdigest()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO audit_logs (
                user_id, username, action, details, ip_address, status,
                created_at, prev_hash, entry_hash
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (user_id, username, action, details, ip_address, status, created, prev_hash, entry_hash),
        )


def get_audit_logs(limit: int = 150):
    with get_connection() as conn:
        return conn.execute(
            "SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()


def verify_audit_chain() -> dict:
    audit_key = key_manager.load_or_create_audit_key()
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()
    expected_prev = "GENESIS"
    broken_at = None
    for row in rows:
        canonical = "|".join(
            [
                str(row["user_id"] or ""),
                row["username"] or "",
                row["action"],
                row["details"] or "",
                row["ip_address"] or "",
                row["status"],
                row["created_at"],
                row["prev_hash"],
            ]
        )
        computed = hmac.new(audit_key, canonical.encode(), sha256).hexdigest()
        if row["prev_hash"] != expected_prev or row["entry_hash"] != computed:
            broken_at = row["id"]
            break
        expected_prev = row["entry_hash"]
    return {
        "count": len(rows),
        "intact": broken_at is None,
        "broken_at": broken_at,
        "tip": expected_prev if rows else "GENESIS",
    }


def get_transfer_stats():
    with get_connection() as conn:
        return conn.execute(
            """
            SELECT transfer_mode, file_size, transfer_time_ms, transfer_status, signature_valid
            FROM transfers
            WHERE transfer_time_ms IS NOT NULL
            ORDER BY created_at DESC
            """
        ).fetchall()


def save_fhir_resource(resource_type: str, resource_id: str, body: str) -> None:
    with get_connection() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO fhir_resources (resource_type, resource_id, body, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (resource_type, resource_id, body, _utcnow()),
        )


def list_fhir_resources(resource_type: str | None = None):
    with get_connection() as conn:
        if resource_type:
            return conn.execute(
                "SELECT * FROM fhir_resources WHERE resource_type = ? ORDER BY created_at DESC",
                (resource_type,),
            ).fetchall()
        return conn.execute("SELECT * FROM fhir_resources ORDER BY created_at DESC").fetchall()


def get_fhir_resource(resource_type: str, resource_id: str):
    with get_connection() as conn:
        return conn.execute(
            "SELECT * FROM fhir_resources WHERE resource_type = ? AND resource_id = ?",
            (resource_type, resource_id),
        ).fetchone()


def count_fhir_resources() -> int:
    with get_connection() as conn:
        return conn.execute("SELECT COUNT(*) AS c FROM fhir_resources").fetchone()["c"]

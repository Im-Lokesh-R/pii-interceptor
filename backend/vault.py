"""
vault.py
────────
AES-256-GCM encryption + SQLite audit store.

AES-GCM is used instead of CBC because:
  - Built-in authentication tag (detects tampered ciphertext)
  - No padding needed
  - Standard choice for modern local vaults
"""

import os
import sqlite3
import secrets
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ─────────────────────────────────────────────────────────────────────────────
# Key management
# ─────────────────────────────────────────────────────────────────────────────

# In this prototype the key is generated fresh each run and lives in memory.
# Upgrade path: derive via PBKDF2 from a user passphrase stored in OS keychain.
_MASTER_KEY: bytes = secrets.token_bytes(32)   # AES-256


def encrypt(plaintext: str) -> tuple[bytes, bytes]:
    """
    Encrypt a string with AES-256-GCM.
    Returns (ciphertext_with_tag, nonce).
    The 16-byte GCM auth tag is appended to the ciphertext automatically.
    """
    nonce = secrets.token_bytes(12)          # 96-bit nonce — GCM standard
    aesgcm = AESGCM(_MASTER_KEY)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode(), None)
    return ciphertext, nonce


def decrypt(ciphertext: bytes, nonce: bytes) -> str:
    """Decrypt and verify AES-256-GCM ciphertext. Raises on tamper."""
    aesgcm = AESGCM(_MASTER_KEY)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext.decode()


# ─────────────────────────────────────────────────────────────────────────────
# Database
# ─────────────────────────────────────────────────────────────────────────────

DB_PATH = Path(__file__).parent / "vault.db"


def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    return c


def init_db() -> None:
    with _conn() as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS session_log (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                started_at   DATETIME NOT NULL,
                browser_tab  TEXT,
                total_blocks INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS pii_interception_audit (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp      DATETIME NOT NULL DEFAULT (datetime('now')),
                entity_type    VARCHAR  NOT NULL,
                mask_tag       VARCHAR  NOT NULL,
                encrypted_pii  BLOB     NOT NULL,
                nonce          BLOB     NOT NULL,
                domain_origin  TEXT     NOT NULL DEFAULT 'unknown',
                session_id     INTEGER  REFERENCES session_log(id),
                risk_level     INTEGER  NOT NULL DEFAULT 1,
                confidence     REAL     NOT NULL DEFAULT 1.0
            );

            CREATE INDEX IF NOT EXISTS idx_audit_entity
                ON pii_interception_audit (entity_type);
            CREATE INDEX IF NOT EXISTS idx_audit_domain
                ON pii_interception_audit (domain_origin);
            CREATE INDEX IF NOT EXISTS idx_audit_risk
                ON pii_interception_audit (risk_level);
        """)


# ─────────────────────────────────────────────────────────────────────────────
# Public helpers
# ─────────────────────────────────────────────────────────────────────────────

def start_session(browser_tab: str) -> int:
    with _conn() as db:
        cur = db.execute(
            "INSERT INTO session_log (started_at, browser_tab) VALUES (?, ?)",
            (datetime.utcnow().isoformat(), browser_tab),
        )
        return cur.lastrowid


def vault_entity(
    *,
    entity_type: str,
    mask_tag: str,
    raw_value: str,
    domain: str,
    session_id: int | None,
    risk_level: int,
    confidence: float,
) -> int:
    """Encrypt raw PII and write audit record. Returns new row id."""
    ciphertext, nonce = encrypt(raw_value)
    with _conn() as db:
        cur = db.execute(
            """INSERT INTO pii_interception_audit
               (entity_type, mask_tag, encrypted_pii, nonce,
                domain_origin, session_id, risk_level, confidence)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (entity_type, mask_tag, ciphertext, nonce,
             domain, session_id, risk_level, confidence),
        )
        if session_id:
            db.execute(
                "UPDATE session_log SET total_blocks = total_blocks + 1 WHERE id = ?",
                (session_id,),
            )
        return cur.lastrowid


def fetch_audit(limit: int = 100) -> list[dict]:
    with _conn() as db:
        rows = db.execute(
            """SELECT id, timestamp, entity_type, mask_tag,
                      domain_origin, session_id, risk_level, confidence
               FROM pii_interception_audit
               ORDER BY timestamp DESC LIMIT ?""",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def fetch_stats() -> dict:
    with _conn() as db:
        total = db.execute(
            "SELECT COUNT(*) FROM pii_interception_audit"
        ).fetchone()[0]

        high_risk = db.execute(
            "SELECT COUNT(*) FROM pii_interception_audit WHERE risk_level = 3"
        ).fetchone()[0]

        by_type = db.execute(
            """SELECT entity_type, COUNT(*) as count
               FROM pii_interception_audit
               GROUP BY entity_type ORDER BY count DESC"""
        ).fetchall()

        by_domain = db.execute(
            """SELECT domain_origin, COUNT(*) as count
               FROM pii_interception_audit
               GROUP BY domain_origin ORDER BY count DESC LIMIT 5"""
        ).fetchall()

        sessions = db.execute(
            "SELECT COUNT(*) FROM session_log"
        ).fetchone()[0]

    return {
        "total_blocked":    total,
        "high_risk_count":  high_risk,
        "session_count":    sessions,
        "by_entity_type":   [dict(r) for r in by_type],
        "top_domains":      [dict(r) for r in by_domain],
    }


def clear_all() -> None:
    with _conn() as db:
        db.execute("DELETE FROM pii_interception_audit")
        db.execute("DELETE FROM session_log")


def reveal_entity(record_id: int) -> str | None:
    """Decrypt and return raw PII for a given audit record (dev/admin only)."""
    with _conn() as db:
        row = db.execute(
            "SELECT encrypted_pii, nonce FROM pii_interception_audit WHERE id = ?",
            (record_id,),
        ).fetchone()
    if not row:
        return None
    return decrypt(bytes(row["encrypted_pii"]), bytes(row["nonce"]))

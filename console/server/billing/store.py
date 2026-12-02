"""Billing persistence — entitlement cache, API keys, metering, daily caps.

SQLite, the same wrapper-owned storage choice as the ledger store. The
entitlement table is a cache: Stripe is the source of truth and webhooks write
here; nothing else does. Key material is stored only as SHA-256 hashes.
Every read used for a gating decision fails closed on storage errors.
"""
import hashlib
import logging
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger("server.billing")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS entitlements (
    subject     TEXT PRIMARY KEY,
    plan        TEXT NOT NULL,
    status      TEXT NOT NULL,
    customer_id TEXT,
    updated_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS api_keys (
    key_id     TEXT PRIMARY KEY,
    key_hash   TEXT NOT NULL UNIQUE,
    subject    TEXT NOT NULL,
    plan       TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS api_usage (
    key_id       TEXT NOT NULL,
    window_start TEXT NOT NULL,
    count        INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (key_id, window_start)
);
CREATE TABLE IF NOT EXISTS daily_runs (
    subject TEXT NOT NULL,
    day     TEXT NOT NULL,
    count   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (subject, day)
);
"""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_day() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def utc_hour_window() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:00Z")


def key_hash(key: str) -> str:
    """API keys are stored hashed; the plaintext is shown to the customer once."""
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


class BillingStore:
    """Entitlement cache + API-key registry + usage counters, fail-closed reads."""

    def __init__(self, path: str):
        self._path = str(path)
        self._lock = threading.Lock()
        with self._lock, self._connect() as conn:
            conn.executescript(_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._path)
        conn.row_factory = sqlite3.Row
        return conn

    # -- entitlement cache (written by webhooks only) -----------------------

    def set_entitlement(self, subject: str, plan: str, status: str,
                        customer_id: Optional[str] = None) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO entitlements (subject, plan, status, customer_id, updated_at) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(subject) DO UPDATE SET plan=excluded.plan, "
                "status=excluded.status, customer_id=excluded.customer_id, "
                "updated_at=excluded.updated_at",
                (subject, plan, status, customer_id, utc_now_iso()))

    def get_entitlement(self, subject: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT subject, plan, status, customer_id, updated_at "
                "FROM entitlements WHERE subject = ?", (subject,)).fetchone()
        if row is None:
            return None
        return dict(row)

    # -- API keys -------------------------------------------------------------

    def create_key(self, key_id: str, hashed_key: str, subject: str, plan: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO api_keys (key_id, key_hash, subject, plan, status, created_at) "
                "VALUES (?, ?, ?, ?, 'active', ?)",
                (key_id, hashed_key, subject, plan, utc_now_iso()))

    def get_key_by_hash(self, hashed_key: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT key_id, key_hash, subject, plan, status, created_at "
                "FROM api_keys WHERE key_hash = ?", (hashed_key,)).fetchone()
        return dict(row) if row else None

    def get_key(self, key_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT key_id, key_hash, subject, plan, status, created_at "
                "FROM api_keys WHERE key_id = ?", (key_id,)).fetchone()
        return dict(row) if row else None

    def list_keys(self, subject: str) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT key_id, subject, plan, status, created_at "
                "FROM api_keys WHERE subject = ? ORDER BY created_at", (subject,)).fetchall()
        return [dict(r) for r in rows]

    def revoke_key_for_subject(self, key_id: str, subject: str) -> bool:
        """Revoke a key only for its owner; a revoked key fails closed at the gate."""
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                "UPDATE api_keys SET status = 'revoked' "
                "WHERE key_id = ? AND subject = ?", (key_id, subject))
        return cursor.rowcount > 0

    # -- metering -------------------------------------------------------------

    def bump_api_usage(self, key_id: str, cap_per_hour: int) -> bool:
        """Atomically count one API call; False when the hourly cap is reached."""
        window = utc_hour_window()
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                "UPDATE api_usage SET count = count + 1 "
                "WHERE key_id = ? AND window_start = ? AND count < ?",
                (key_id, window, cap_per_hour))
            if cursor.rowcount == 1:
                return True
            conn.execute(
                "INSERT INTO api_usage (key_id, window_start, count) VALUES (?, ?, 1) "
                "ON CONFLICT(key_id, window_start) DO NOTHING", (key_id, window))
            row = conn.execute(
                "SELECT count FROM api_usage WHERE key_id = ? AND window_start = ?",
                (key_id, window)).fetchone()
        return row is not None and row["count"] <= cap_per_hour

    def usage_this_window(self, key_id: str) -> int:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT count FROM api_usage WHERE key_id = ? AND window_start = ?",
                (key_id, utc_hour_window())).fetchone()
        return row["count"] if row else 0

    # -- Observer daily cap -----------------------------------------------------

    def record_daily_run(self, subject: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO daily_runs (subject, day, count) VALUES (?, ?, 1) "
                "ON CONFLICT(subject, day) DO UPDATE SET count = count + 1",
                (subject, utc_day()))

    def daily_run_count(self, subject: str) -> int:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT count FROM daily_runs WHERE subject = ? AND day = ?",
                (subject, utc_day())).fetchone()
        return row["count"] if row else 0


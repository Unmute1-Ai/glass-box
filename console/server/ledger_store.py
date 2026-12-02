"""Durable receipt persistence — a wrapper concern, kept outside the harness.

Same schema the harness emits: (seq, kind, payload, prev_hash, digest), grouped
per run_id. Chain integrity is verified with the harness's own Ledger.verify(),
so the store cannot drift from the harness's definition of a valid chain.
"""
import json
import sqlite3
import threading
from typing import Any, Dict, List, Optional, Sequence, Tuple

from u1_harness.ledger import Ledger, Receipt

_SCHEMA = """
CREATE TABLE IF NOT EXISTS receipts (
    seq        INTEGER NOT NULL,
    kind       TEXT    NOT NULL,
    payload    TEXT    NOT NULL,
    prev_hash  TEXT    NOT NULL,
    digest     TEXT    NOT NULL,
    run_id     TEXT    NOT NULL,
    created_at TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (run_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_receipts_run_id ON receipts (run_id);
"""


class LedgerStore:
    """SQLite-backed append-only store for one run's receipt chain."""

    def __init__(self, path: str):
        self._path = str(path)
        self._lock = threading.Lock()
        with self._connect() as conn:
            conn.executescript(_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._path)
        conn.row_factory = sqlite3.Row
        return conn

    def persist_run(self, run_id: str, receipts: Sequence[Dict[str, Any]]) -> int:
        """Write one run's full receipt chain, as (seq, kind, payload, prev_hash, digest)
        dicts. Rows are immutable once written."""
        rows = [(r["seq"], r["kind"], json.dumps(r["payload"], sort_keys=True),
                 r["prev_hash"], r["digest"], run_id) for r in receipts]
        with self._lock, self._connect() as conn:
            conn.executemany(
                "INSERT INTO receipts (seq, kind, payload, prev_hash, digest, run_id) "
                "VALUES (?, ?, ?, ?, ?, ?)", rows)
        return len(rows)

    def get_run(self, run_id: str) -> List[Dict[str, Any]]:
        """The persisted chain, field-for-field as the harness emitted it."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT seq, kind, payload, prev_hash, digest FROM receipts "
                "WHERE run_id = ? ORDER BY seq", (run_id,)).fetchall()
        return [{"seq": row["seq"], "kind": row["kind"], "payload": json.loads(row["payload"]),
                 "prev_hash": row["prev_hash"], "digest": row["digest"]} for row in rows]

    def verify_run(self, run_id: str) -> Tuple[bool, Optional[int]]:
        """Re-walk the persisted chain using the harness's own verify()."""
        rows = self.get_run(run_id)
        ledger = Ledger()
        ledger.receipts = [
            Receipt(r["seq"], r["kind"], r["payload"], r["prev_hash"], r["digest"])
            for r in rows
        ]
        return ledger.verify()


def receipts_to_dicts(receipts: Sequence[Receipt]) -> List[Dict[str, Any]]:
    """Serialize harness Receipt objects into the persisted dict schema."""
    return [{"seq": r.seq, "kind": r.kind, "payload": dict(r.payload),
             "prev_hash": r.prev_hash, "digest": r.digest} for r in receipts]

"""LEDGER — append-only, hash-chained receipts.

Every stage of a decision writes a receipt: Source → Evidence → Assessment →
Consent → Authorization → Execution → Verification (→ Recovery). The chain
verifies end-to-end; any tampering breaks it at the first altered link.
"""
import hashlib
import json
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

GENESIS = "0" * 64


@dataclass(frozen=True)
class Receipt:
    seq: int
    kind: str
    payload: Dict
    prev_hash: str
    digest: str


def _digest(seq: int, kind: str, payload: Dict, prev: str) -> str:
    blob = json.dumps({"seq": seq, "kind": kind, "payload": payload, "prev": prev},
                      sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode()).hexdigest()


class Ledger:
    def __init__(self):
        self.receipts: List[Receipt] = []

    def append(self, kind: str, payload: Dict) -> Receipt:
        seq = len(self.receipts)
        prev = self.receipts[-1].digest if self.receipts else GENESIS
        r = Receipt(seq, kind, dict(payload), prev, _digest(seq, kind, payload, prev))
        self.receipts.append(r)
        return r

    def verify(self) -> Tuple[bool, Optional[int]]:
        """Walk the chain. Returns (ok, first_bad_seq)."""
        prev = GENESIS
        for r in self.receipts:
            if r.prev_hash != prev or r.digest != _digest(r.seq, r.kind, r.payload, r.prev_hash):
                return False, r.seq
            prev = r.digest
        return True, None

    def find(self, kind: str) -> List[Receipt]:
        return [r for r in self.receipts if r.kind == kind]

    def export(self) -> str:
        return json.dumps([{"seq": r.seq, "kind": r.kind, "payload": r.payload,
                            "prev": r.prev_hash, "digest": r.digest}
                           for r in self.receipts], indent=2)

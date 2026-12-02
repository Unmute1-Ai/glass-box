"""API-key issuance and metering — paid tiers only, fail closed on revocation.

Keys are random, stored only as SHA-256 hashes, and shown to the customer once
at issuance. Every metered call is counted against the plan's hourly cap; a
revoked or unknown key denies before any harness work happens.
"""
import secrets
from typing import Any, Dict, Optional

from server.billing.plans import TEST_MODE_LABEL
from server.billing.store import BillingStore, key_hash

KEY_PREFIX = "u1_test_"


def issue_key(store: BillingStore, subject: str, plan_id: str) -> Dict[str, Any]:
    """Mint one key for an active paid-plan subject. Plaintext appears exactly once."""
    plaintext = KEY_PREFIX + secrets.token_urlsafe(24)
    key_id = "key_" + secrets.token_hex(8)
    store.create_key(key_id, key_hash(plaintext), subject, plan_id)
    return {"key_id": key_id, "key": plaintext, "plan": plan_id, "mode": TEST_MODE_LABEL}


def authenticate(store: BillingStore, presented_key: str) -> Optional[Dict[str, Any]]:
    """Resolve a presented key to its record; None for unknown, and a revoked
    record for revoked keys — both deny at the caller."""
    if not presented_key:
        return None
    return store.get_key_by_hash(key_hash(presented_key))


def is_revoked(key_record: Optional[Dict[str, Any]]) -> bool:
    return key_record is None or key_record.get("status") != "active"


def meter(store: BillingStore, key_record: Dict[str, Any], cap_per_hour: int) -> bool:
    """Count one call against the key's hourly cap. False = capped (deny)."""
    return store.bump_api_usage(key_record["key_id"], cap_per_hour)

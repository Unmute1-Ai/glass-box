"""Trusted-service example for signing Ghost Auditor decisions.

Install cryptography and rfc8785 in the isolated Ghost risk service.
Do not run this signer inside the LLM/agent process or expose its key/tool.
"""
from __future__ import annotations

import base64
import time
import uuid
from typing import Any

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def canonical_json(value: Any) -> bytes:
    """RFC 8785 canonical JSON, compatible with the U1-SiQ bridge."""
    return rfc8785.dumps(value)


def sign_auditor_decision(
    private_key: Ed25519PrivateKey,
    *,
    proposal_id: str,
    original_envelope_hash: str,
    auditor_decision: dict[str, Any],
    ttl_ms: int = 30_000,
) -> dict[str, Any]:
    """Sign a completed Auditor decision after trusted-side validation."""
    decision = auditor_decision.get("decision")
    approved = auditor_decision.get("approved")
    if decision not in ("approve", "veto") or approved is not (decision == "approve"):
        raise ValueError("inconsistent Ghost decision")
    checks = auditor_decision.get("checks")
    if not isinstance(checks, list) or not checks:
        raise ValueError("missing structured risk checks")
    if decision == "approve" and any(c.get("ok") is not True for c in checks):
        raise ValueError("cannot sign approval with failed checks")
    if ttl_ms <= 0 or ttl_ms > 60_000:
        raise ValueError("attestation TTL outside configured limit")

    now = int(time.time() * 1000)
    body = {
        "schemaVersion": "ghost-risk-attestation/v1",
        "issuer": "ghost-risk-service",
        "proposalId": proposal_id,
        "envelopeHash": original_envelope_hash,
        "decision": decision,
        "approved": approved,
        "checks": checks,
        "issuedAt": now,
        "expiresAt": now + ttl_ms,
        "nonce": str(uuid.uuid4()),
    }
    signature = private_key.sign(canonical_json(body))
    return {
        **body,
        "signature": base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii"),
    }


def public_key_base64url(private_key: Ed25519PrivateKey) -> str:
    raw = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

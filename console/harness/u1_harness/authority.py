"""Sentinel — the authority gate.

Evaluates a proposed action against EXPLICIT authority granted to a principal.
Fail-closed: unknown principal, unknown action, missing policy, missing evidence,
or missing consent all resolve to DENY. Confidence is structurally absent from
this API — there is no parameter for it.
"""
from dataclasses import dataclass
from enum import Enum
from typing import Dict, Optional, Tuple

from .evaluation import Evidence


@dataclass(frozen=True)
class Capability:
    """A principal-bound grant. Unforgeable by construction: only the policy
    holder creates these; evaluators cannot."""
    principal: str
    action_type: str          # e.g. "send_message", "place_emergency_call"
    scope: str                # e.g. "urn:u1:telephony:home", or "*" for any scope
    max_urgency: int = 5
    capability_id: str = ""   # filled by Sentinel registry

    def __post_init__(self):
        if not self.capability_id:
            object.__setattr__(self, "capability_id", f"cap:{self.principal}:{self.action_type}:{self.scope}")


class DenyReason(Enum):
    NO_CAPABILITY = "no capability granted to principal for this action"
    SCOPE_MISMATCH = "capability does not cover this scope"
    URGENCY_EXCEEDS = "urgency exceeds the capability's grant"
    CONSENT_MISSING = "action class requires consent and none is recorded"
    EVIDENCE_MISSING = "action class requires evidence of a kind not supplied"
    FAIL_CLOSED = "policy could not establish permission; absence of permission is a boundary, not an invitation"


@dataclass(frozen=True)
class AuthorityRequest:
    principal: str
    action_type: str
    scope: str
    urgency: int
    evidence: Tuple[Evidence, ...] = ()
    consent_id: Optional[str] = None


@dataclass(frozen=True)
class AuthorityDecision:
    granted: bool
    reason: str
    capability_id: Optional[str] = None


class Sentinel:
    """The gate. Intelligence recommends; Sentinel decides."""

    def __init__(self, capabilities=(), consent_store=None,
                 require_consent=frozenset({"place_emergency_call", "share_health_record",
                                            "share_location", "modify_device_setting"}),
                 require_evidence=frozenset({"place_emergency_call", "modify_device_setting"})):
        self._caps: Dict[str, Capability] = {}
        for cap in capabilities:
            self._caps[cap.capability_id] = cap
        self.consent_store = consent_store
        self.require_consent = frozenset(require_consent)
        self.require_evidence = frozenset(require_evidence)

    def grant(self, cap: Capability) -> Capability:
        self._caps[cap.capability_id] = cap
        return cap

    def revoke(self, cap_id: str) -> None:
        self._caps.pop(cap_id, None)

    def decide(self, req: AuthorityRequest) -> AuthorityDecision:
        candidates = [c for c in self._caps.values()
                      if c.principal == req.principal and c.action_type == req.action_type]
        if not candidates:
            return AuthorityDecision(False, DenyReason.NO_CAPABILITY.value)

        cap = next((c for c in candidates if c.scope == "*" or c.scope == req.scope), None)
        if cap is None:
            return AuthorityDecision(False, DenyReason.SCOPE_MISMATCH.value)
        if req.urgency > cap.max_urgency:
            return AuthorityDecision(False, DenyReason.URGENCY_EXCEEDS.value)

        if req.action_type in self.require_evidence:
            kinds = {e.kind for e in req.evidence}
            if "verification" not in kinds:
                return AuthorityDecision(False, DenyReason.EVIDENCE_MISSING.value, cap.capability_id)

        if req.action_type in self.require_consent:
            if not (self.consent_store and self.consent_store.covers(req.consent_id, req.action_type, req.scope)):
                return AuthorityDecision(False, DenyReason.CONSENT_MISSING.value, cap.capability_id)

        return AuthorityDecision(True, "granted under principal-bound capability", cap.capability_id)

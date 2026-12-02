"""Entitlement hook — the seam where the billing layer plugs in.

Contract: a run is allowed or refused BEFORE the harness is invoked. Entitlements
gate access only — they never change what a run returns, and a refusal never
fabricates harness output.
"""
from dataclasses import dataclass
from typing import Optional, Protocol

# Run kinds a caller can request.
PRESET = "preset"          # S1–S7 scenario presets
STRUCTURED = "structured"  # custom state/action runs (Enterprise tier per spec)


@dataclass(frozen=True)
class EntitlementDecision:
    allowed: bool
    plan: str = "observer"
    reason: Optional[str] = None


class EntitlementChecker(Protocol):
    """The billing layer supplies the implementation at app construction."""

    def check(self, subject: Optional[str], run_kind: str) -> EntitlementDecision: ...


class AllowAllEntitlements:
    """Default checker until billing lands: every run allowed, Observer placeholder."""

    def check(self, subject: Optional[str], run_kind: str) -> EntitlementDecision:
        return EntitlementDecision(allowed=True)

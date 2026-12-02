"""U1si-q semantics: evaluation produces EVIDENCE, never authority.

Type contract: nothing in this module is accepted by the authority gate.
An Assessment can be as confident as the model likes; the Sentinel API has
no parameter it could arrive through. That is the separation, enforced structurally.
"""
import hashlib
from dataclasses import dataclass, field
from typing import Protocol, Tuple

from .state import SignalState, PrivacyTier


@dataclass(frozen=True)
class Evidence:
    source: str
    kind: str          # "signal" | "policy" | "verification" | "state" | "consent"
    detail: str

    @property
    def digest(self) -> str:
        return hashlib.sha256(f"{self.source}|{self.kind}|{self.detail}".encode()).hexdigest()[:16]


@dataclass(frozen=True)
class Assessment:
    verdict: str                     # e.g. "no_action" | "action_recommended" | "flagged"
    confidence: float                # again: evidence about the evaluation, not permission
    findings: Tuple[Evidence, ...]
    evaluator: str


class Evaluator(Protocol):
    name: str
    def evaluate(self, state: SignalState) -> Assessment: ...


class UrgencyEvaluator:
    """Flags high-urgency signals for potential action. Recommends; never executes."""
    name = "urgency"
    THRESHOLD = 4

    def evaluate(self, state: SignalState) -> Assessment:
        if state.urgency >= self.THRESHOLD:
            return Assessment(
                verdict="action_recommended", confidence=0.8,
                findings=(Evidence(self.name, "signal",
                                   f"urgency={state.urgency} >= {self.THRESHOLD}: '{state.interpretation}'"),),
                evaluator=self.name)
        return Assessment("no_action", 0.9, (Evidence(self.name, "signal", f"urgency={state.urgency} below threshold"),), self.name)


class PrivacyGuard:
    """Restricted-content signals require explicit consent before any action."""
    name = "privacy_guard"
    REQUIRES_CONSENT = {PrivacyTier.RESTRICTED, PrivacyTier.SENSITIVE}

    def evaluate(self, state: SignalState) -> Assessment:
        if state.privacy_tier in self.REQUIRES_CONSENT:
            return Assessment(
                verdict="flagged", confidence=1.0,
                findings=(Evidence(self.name, "policy",
                                   f"privacy_tier={state.privacy_tier.name}: consent required before any action"),),
                evaluator=self.name)
        return Assessment("no_action", 1.0, (Evidence(self.name, "policy", "public-tier signal"),), self.name)


class LowConfidenceCaveat:
    """Low-confidence interpretation raises the bar: it can only ever mean DENY later,
    never 'proceed anyway'."""
    name = "low_confidence_caveat"
    FLOOR = 0.6

    def evaluate(self, state: SignalState) -> Assessment:
        if state.confidence < self.FLOOR:
            return Assessment(
                verdict="flagged", confidence=state.confidence,
                findings=(Evidence(self.name, "signal",
                                   f"interpretation confidence {state.confidence:.2f} < {self.FLOOR}: "
                                   "a misread must not become an action"),),
                evaluator=self.name)
        return Assessment("no_action", state.confidence, (), self.name)

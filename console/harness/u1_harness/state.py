"""SSF-lite: per-turn signal state.

A deliberately small version of the SSF tuple: it carries what the system THINKS
was meant. Every field is evidence about the user's signal. None of it is authority.
"""
from dataclasses import dataclass
from enum import Enum


class PrivacyTier(Enum):
    PUBLIC = 0
    SENSITIVE = 1
    RESTRICTED = 2


@dataclass(frozen=True)
class SignalState:
    """S(t) = {I, E, C, A, P, M, U, T} — one turn of interpreted signal."""
    interpretation: str            # I — what the system thinks was meant
    confidence: float              # C — model confidence. EVIDENCE ONLY. The gate cannot receive it.
    emotion: str = "neutral"       # E
    accessibilities: tuple = ()    # A — e.g. ("ASL", "captions", "simple_language")
    privacy_tier: PrivacyTier = PrivacyTier.PUBLIC   # P
    meaning_graph: tuple = ()      # M — (subject, predicate, object) triples, VGDT-lite
    urgency: int = 1               # U — 1..5
    topic: str = ""                # T
    turn: int = 0                  # chain position: state this turn links to the previous

    def next_turn(self, **updates) -> "SignalState":
        base = dict(
            interpretation=self.interpretation, confidence=self.confidence,
            emotion=self.emotion, accessibilities=self.accessibilities,
            privacy_tier=self.privacy_tier, meaning_graph=self.meaning_graph,
            urgency=self.urgency, topic=self.topic,
        )
        base.update(updates)
        return SignalState(turn=self.turn + 1, **base)

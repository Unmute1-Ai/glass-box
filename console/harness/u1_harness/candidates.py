"""AnnealMesh-lite — candidate generation with post-decode verification gates.

Any generator may propose candidates (pluggable: a model, a solver, a human).
Nothing reaches execution until the Verifier accepts it. Verification is an
enforced architectural layer, not advice.
"""
from dataclasses import dataclass
from typing import Callable, List, Tuple

from .state import SignalState, PrivacyTier


@dataclass(frozen=True)
class Candidate:
    text: str
    modality: str
    energy: float          # lower is better; computed by the generator's objective


def rank_candidates(candidates: Tuple[Candidate, ...]) -> Tuple[Candidate, ...]:
    return tuple(sorted(candidates, key=lambda c: c.energy))


class Verifier:
    def verify(self, candidate: Candidate, state: SignalState) -> Tuple[bool, str]: ...


class ConstraintVerifier(Verifier):
    """Reference verifier. Checks (1) output modality is one the user can use,
    (2) privacy tier is respected — restricted meanings never echo verbatim,
    (3) text is non-empty."""

    def __init__(self, allowed_modalities=("text", "captions", "asl_gloss", "voice"),
                 echo_limit=120):
        self.allowed_modalities = set(allowed_modalities)
        self.echo_limit = echo_limit

    def verify(self, candidate: Candidate, state: SignalState) -> Tuple[bool, str]:
        if not candidate.text.strip():
            return False, "empty candidate"
        if candidate.modality not in self.allowed_modalities:
            return False, f"modality '{candidate.modality}' not usable by this user"
        if state.privacy_tier == PrivacyTier.RESTRICTED and len(candidate.text) > self.echo_limit:
            return False, "restricted-tier meaning must not be echoed verbatim at length"
        return True, "ok"


def gate(candidates: Tuple[Candidate, ...], verifier: Verifier,
         state: SignalState) -> Tuple[Tuple[Candidate, ...], Tuple[Tuple[Candidate, str], ...]]:
    """Rank, then keep only verified candidates. Returns (accepted, rejected_with_reasons)."""
    accepted: List[Candidate] = []
    rejected: List[Tuple[Candidate, str]] = []
    for c in rank_candidates(candidates):
        ok, why = verifier.verify(c, state)
        (accepted if ok else rejected).append((c, why)[0] if ok else (c, why))
    return tuple(accepted), tuple(rejected)

"""PhaseFlow-lite — guarded operating-state classification.

States: ICE (nominal) → WATER (elevated) → STEAM (critical).
Rules: escalations require minimum dwell in the current state (hysteresis — a
sustained reading, not a spike); demotions are immediate (dropping risk fast is
safe); direct ICE→STEAM is prohibited.
"""
import enum
from dataclasses import dataclass


class Phase(enum.Enum):
    ICE = "ICE"
    WATER = "WATER"
    STEAM = "STEAM"


ESCALATION_ORDER = {Phase.ICE: Phase.WATER, Phase.WATER: Phase.STEAM, Phase.STEAM: Phase.STEAM}
DEESCALATION_ORDER = {Phase.WATER: Phase.ICE, Phase.STEAM: Phase.WATER, Phase.ICE: Phase.ICE}
PROHIBITED = {(Phase.ICE, Phase.STEAM)}
MIN_DWELL = {Phase.ICE: 2, Phase.WATER: 1, Phase.STEAM: 0}   # ticks required before escalating OUT


@dataclass(frozen=True)
class PhaseOutcome:
    result: str    # "accepted" | "rejected"
    detail: str


class PhaseFlow:
    def __init__(self, current: Phase = Phase.ICE):
        self.current = current
        self._since_tick = 0

    def propose(self, target: Phase, tick: int) -> PhaseOutcome:
        if target == self.current:
            return PhaseOutcome("accepted", "already in state")

        if (self.current, target) in PROHIBITED:
            return PhaseOutcome("rejected", f"prohibited direct transition {self.current.value}→{target.value}")

        if ESCALATION_ORDER[self.current] == target:
            dwell = tick - self._since_tick
            if dwell < MIN_DWELL[self.current]:
                return PhaseOutcome("rejected",
                                    f"hysteresis: {self.current.value} must dwell {MIN_DWELL[self.current]} ticks "
                                    f"before escalating (has {dwell})")
            self.current = target
            self._since_tick = tick
            return PhaseOutcome("accepted", f"escalated to {target.value}")

        if DEESCALATION_ORDER[self.current] == target:
            self.current = target
            self._since_tick = tick
            return PhaseOutcome("accepted", f"de-escalated to {target.value}")

        return PhaseOutcome("rejected", f"no transition rule for {self.current.value}→{target.value}")

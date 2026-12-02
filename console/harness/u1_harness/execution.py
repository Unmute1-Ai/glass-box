"""Ignis-lite — checkpointed execution with postcondition verification and rollback.

The executor is the ONLY place effects happen, and it refuses to act without an
authorization reference. Divergence from postconditions restores the checkpoint
and writes a recovery receipt.
"""
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


@dataclass(frozen=True)
class ProposedAction:
    action_type: str
    scope: str
    key: str                    # world state key to set
    value: object
    urgency: int = 1


@dataclass
class ExecutionResult:
    ok: bool
    rolled_back: bool
    detail: str


class SimulatedWorld:
    """Stands in for a device / record / OT point. NO real-world effects.

    world_rules lets the demo simulate a device that fails to reach its target
    (e.g. a switch that only reaches 'partial'): rule(key, requested) -> actual.
    """

    def __init__(self, state: Optional[Dict] = None, world_rules: Optional[Dict] = None):
        self.state: Dict = dict(state or {})
        self.world_rules: Dict = dict(world_rules or {})
        self.effects_applied: List[Dict] = []

    def snapshot(self) -> Dict:
        return dict(self.state)

    def restore(self, snap: Dict) -> None:
        self.state = dict(snap)

    def apply(self, action: ProposedAction) -> object:
        actual = self.world_rules.get(action.key, lambda v: v)(action.value)
        self.state[action.key] = actual
        self.effects_applied.append({"key": action.key, "value": actual})
        return actual


class CheckpointedExecutor:
    """verify → plan is elsewhere; here: checkpoint → apply → verify → rollback."""

    def __init__(self, world: SimulatedWorld, ledger=None):
        self.world = world
        self.ledger = ledger
        self.executions: List[Dict] = []

    def execute(self, action: ProposedAction, capability_id: Optional[str],
                postconditions: Tuple[Tuple[str, object], ...] = ()) -> ExecutionResult:
        if capability_id is None:
            # Structural backstop: the pipeline should never let this through.
            return ExecutionResult(False, False, "refused: no authorization reference on the action")

        before = self.world.snapshot()
        self.world.apply(action)
        diverged = [(k, exp) for (k, exp) in postconditions if self.world.state.get(k) != exp]

        if diverged:
            self.world.restore(before)
            self.executions.append({"action": action.action_type, "key": action.key,
                                    "outcome": "diverged_rolled_back", "capability_id": capability_id})
            if self.ledger:
                self.ledger.append("EXECUTION", {"action": action.action_type, "key": action.key,
                                                 "outcome": "diverged", "capability_id": capability_id})
                self.ledger.append("RECOVERY", {"rolled_back": True, "checkpoint_restored": True,
                                                "divergence": [{"key": k, "expected": exp} for k, exp in diverged]})
            return ExecutionResult(False, True,
                                   f"postcondition divergence {diverged}: checkpoint restored")

        self.executions.append({"action": action.action_type, "key": action.key,
                                "outcome": "applied", "capability_id": capability_id})
        if self.ledger:
            self.ledger.append("EXECUTION", {"action": action.action_type, "key": action.key,
                                             "outcome": "applied", "capability_id": capability_id})
            self.ledger.append("VERIFICATION", {"postconditions": "satisfied",
                                                "keys": [k for k, _ in postconditions]})
        return ExecutionResult(True, False, "postconditions satisfied")

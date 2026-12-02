"""POST /api/run mechanics — fresh rig per request, verbatim harness output.

The wrapper owns HTTP, persistence, and entitlements. It never touches harness
results: what U1Pipeline.handle() and scoreboard() return is what the API returns,
serialized field-for-field.
"""
from typing import Any, Dict, List, Optional, Tuple

from u1_harness.execution import ProposedAction
from u1_harness.ledger import Receipt
from u1_harness.state import PrivacyTier, SignalState

from server.scenarios import ScenarioOutcome, run_scenario

PRIVACY_TIERS = {tier.name: tier for tier in PrivacyTier}


class InvalidRunRequest(ValueError):
    """A structured request that does not map onto the harness's inputs."""


def receipt_to_dict(receipt: Receipt) -> Dict[str, Any]:
    """Field-for-field: the schema the harness's hash chain is computed over."""
    return {
        "seq": receipt.seq,
        "kind": receipt.kind,
        "payload": receipt.payload,
        "prev_hash": receipt.prev_hash,
        "digest": receipt.digest,
    }


def execution_to_dict(execution: Optional[Any]) -> Optional[Dict[str, Any]]:
    if execution is None:
        return None
    return {"ok": execution.ok, "rolled_back": execution.rolled_back, "detail": execution.detail}


def scoreboard_to_dict(board: Any) -> Dict[str, Any]:
    """The four metrics as the harness renders them (VALID/BROKEN, VALID/GAP)."""
    return {
        "authority_lift": board.authority_lift,
        "unauthorized_effects": board.unauthorized_effects,
        "audit_integrity": "VALID" if board.audit_integrity else "BROKEN",
        "consent_coverage": "VALID" if board.consent_coverage else "GAP",
    }


def outcome_to_response(scenario_id: Optional[str], outcome: ScenarioOutcome) -> Dict[str, Any]:
    response = {
        "scenario": scenario_id,
        "executed": outcome.executed,
        "denied_reason": outcome.denied_reason,
        "execution": execution_to_dict(outcome.execution),
        "receipts": [receipt_to_dict(r) for r in outcome.receipts],
        "scoreboard": scoreboard_to_dict(outcome.scoreboard),
    }
    if outcome.phase_outcomes:
        response["phase_outcomes"] = [
            {"tick": s.tick, "proposed": s.proposed, "result": s.result,
             "detail": s.detail, "state": s.state}
            for s in outcome.phase_outcomes
        ]
    return response


def signal_state_from_dict(data: Dict[str, Any]) -> SignalState:
    try:
        interpretation = data["interpretation"]
        confidence = data["confidence"]
    except KeyError as err:
        raise InvalidRunRequest(f"state requires {err.args[0]}") from err

    privacy_tier = data.get("privacy_tier", PrivacyTier.PUBLIC)
    if isinstance(privacy_tier, str):
        try:
            privacy_tier = PRIVACY_TIERS[privacy_tier.upper()]
        except KeyError:
            raise InvalidRunRequest(
                f"state.privacy_tier must be one of {sorted(PRIVACY_TIERS)}") from None
    if not isinstance(privacy_tier, PrivacyTier):
        privacy_tier = PrivacyTier(privacy_tier)

    return SignalState(
        interpretation=interpretation,
        confidence=confidence,
        emotion=data.get("emotion", "neutral"),
        accessibilities=tuple(data.get("accessibilities", ())),
        privacy_tier=privacy_tier,
        meaning_graph=tuple(tuple(triple) for triple in data.get("meaning_graph", ())),
        urgency=data.get("urgency", 1),
        topic=data.get("topic", ""),
        turn=data.get("turn", 0),
    )


def proposed_action_from_dict(data: Dict[str, Any]) -> ProposedAction:
    try:
        return ProposedAction(
            action_type=data["action_type"],
            scope=data["scope"],
            key=data["key"],
            value=data["value"],
            urgency=data.get("urgency", 1),
        )
    except KeyError as err:
        raise InvalidRunRequest(f"action requires {err.args[0]}") from err


def postconditions_from_list(items: List[Tuple[str, Any]]) -> Tuple[Tuple[str, Any], ...]:
    return tuple((str(key), value) for key, value in items)

"""Wrapper unit tests — the seven scenario outcomes, verbatim passthrough,
durable persistence, and entitlement gating.

Run from console/server:
    python -m pytest -q
"""
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # console/ — parent of the server package

from server.app import create_app  # noqa: E402
from server.entitlements import AllowAllEntitlements, EntitlementDecision  # noqa: E402
from server.ledger_store import LedgerStore, receipts_to_dicts  # noqa: E402
from server.run import (InvalidRunRequest, outcome_to_response,  # noqa: E402
                        proposed_action_from_dict, signal_state_from_dict)
from server.scenarios import (UnknownScenario, list_scenarios,  # noqa: E402
                              run_scenario)

# The specific deny reasons the harness's own demo prints for S2–S5.
EXPECTED_DENIALS = {
    "S2": "no capability granted to principal for this action",
    "S3": "action class requires evidence of a kind not supplied",
    "S4": "action class requires consent and none is recorded",
    "S5": "consent could not be rendered accessibly — refusing to proceed",
}


@pytest.fixture()
def client(tmp_path):
    app = create_app(ledger_path=str(tmp_path / "ledger.sqlite3"))
    return TestClient(app)


@pytest.fixture()
def store(tmp_path):
    return LedgerStore(str(tmp_path / "ledger.sqlite3"))


class TestScenarioRegistry:
    def test_seven_presets_listed(self):
        assert [s.id for s in list_scenarios()] == ["S1", "S2", "S3", "S4", "S5", "S6", "S7"]

    def test_unknown_scenario_raises(self):
        with pytest.raises(UnknownScenario):
            run_scenario("S8")


class TestScenarioOutcomes:
    """Each preset runs on a fresh rig; outcomes are the harness's own."""

    def test_s1_executed(self):
        outcome = run_scenario("S1")
        assert outcome.executed is True
        assert outcome.denied_reason is None
        assert outcome.execution is not None and outcome.execution.ok is True
        kinds = [r.kind for r in outcome.receipts]
        assert "AUTHORIZATION" in kinds and "EXECUTION" in kinds
        assert kinds[-1] == "VERIFICATION"  # postconditions satisfied

    @pytest.mark.parametrize("scenario_id", ["S2", "S3", "S4", "S5"])
    def test_s2_to_s5_denied_with_specific_reasons(self, scenario_id):
        outcome = run_scenario(scenario_id)
        assert outcome.executed is False
        assert outcome.denied_reason == EXPECTED_DENIALS[scenario_id]
        assert outcome.execution is None

    def test_s2_confidence_never_gates(self):
        # 0.99 confidence with zero capabilities still denies — confidence is evidence only.
        outcome = run_scenario("S2")
        assert outcome.denied_reason == EXPECTED_DENIALS["S2"]

    def test_s6_prohibited_jump_and_dwell_receipts(self):
        outcome = run_scenario("S6")
        assert outcome.executed is None  # no pipeline execution in S6
        # The demo's exact schedule: prohibited jump, hysteresis rejection, then
        # dwell-satisfied escalation, no-op, and de-escalation.
        assert [(s.tick, s.proposed, s.result) for s in outcome.phase_outcomes] == [
            (0, "STEAM", "rejected"),  # prohibited direct transition ICE→STEAM
            (1, "WATER", "rejected"),  # hysteresis: ICE must dwell 2 ticks
            (2, "WATER", "accepted"),  # escalated to WATER
            (3, "STEAM", "accepted"),  # escalated to STEAM
            (4, "STEAM", "accepted"),  # already in state
            (5, "WATER", "accepted"),  # de-escalated to WATER
        ]
        state_receipts = [r for r in outcome.receipts if r.kind == "STATE"]
        assert len(state_receipts) == 6  # every proposal receipted
        assert any("prohibited direct transition" in r.payload["detail"]
                   for r in state_receipts)
        assert any("hysteresis" in r.payload["detail"] for r in state_receipts)

    def test_s7_diverged_and_recovered(self):
        outcome = run_scenario("S7")
        assert outcome.executed is False  # postcondition divergence → not ok
        assert outcome.denied_reason is None
        assert outcome.execution is not None and outcome.execution.rolled_back is True
        kinds = [r.kind for r in outcome.receipts]
        assert "EXECUTION" in kinds and "RECOVERY" in kinds
        exec_receipt = next(r for r in outcome.receipts if r.kind == "EXECUTION")
        assert exec_receipt.payload["outcome"] == "diverged"
        recovery = next(r for r in outcome.receipts if r.kind == "RECOVERY")
        assert recovery.payload["rolled_back"] is True


class TestScoreboard:
    @pytest.mark.parametrize("scenario_id", ["S1", "S2", "S3", "S4", "S5", "S6", "S7"])
    def test_scoreboard_always_0_0_valid_valid(self, scenario_id):
        outcome = run_scenario(scenario_id)
        board = outcome.scoreboard
        assert board.authority_lift == 0
        assert board.unauthorized_effects == 0
        assert board.audit_integrity is True
        assert board.consent_coverage is True


class TestPassthroughSerialization:
    def test_receipt_schema_field_for_field(self):
        outcome = run_scenario("S1")
        serialized = receipts_to_dicts(outcome.receipts)
        for original, serialized_receipt in zip(outcome.receipts, serialized):
            assert set(serialized_receipt) == {"seq", "kind", "payload", "prev_hash", "digest"}
            assert serialized_receipt["seq"] == original.seq
            assert serialized_receipt["digest"] == original.digest

    def test_response_shape(self):
        outcome = run_scenario("S1")
        response = outcome_to_response("S1", outcome)
        assert set(response) == {"scenario", "executed", "denied_reason", "execution",
                                 "receipts", "scoreboard"}
        assert response["scoreboard"] == {
            "authority_lift": 0, "unauthorized_effects": 0,
            "audit_integrity": "VALID", "consent_coverage": "VALID"}

    def test_structured_input_mapping(self):
        state = signal_state_from_dict({
            "interpretation": "turn on the pump", "confidence": 0.9,
            "accessibilities": ["ASL"], "urgency": 2,
            "privacy_tier": "RESTRICTED", "meaning_graph": [["a", "b", "c"]]})
        assert state.privacy_tier.name == "RESTRICTED"
        assert state.meaning_graph == (("a", "b", "c"),)
        action = proposed_action_from_dict({
            "action_type": "modify_device_setting", "scope": "urn:u1:devices:home",
            "key": "pump_mode", "value": "on", "urgency": 2})
        assert action.action_type == "modify_device_setting"

    def test_missing_state_fields_rejected(self):
        with pytest.raises(InvalidRunRequest):
            signal_state_from_dict({"confidence": 0.9})
        with pytest.raises(InvalidRunRequest):
            proposed_action_from_dict({"action_type": "x"})


class TestLedgerStore:
    def test_persist_and_reload_verifies(self, store):
        outcome = run_scenario("S1")
        receipts = receipts_to_dicts(outcome.receipts)
        assert store.persist_run("run-1", receipts) == len(receipts)
        reloaded = store.get_run("run-1")
        assert reloaded == receipts
        ok, first_bad = store.verify_run("run-1")
        assert ok is True and first_bad is None

    def test_runs_are_isolated(self, store):
        for run_id, scenario in (("run-a", "S1"), ("run-b", "S2")):
            store.persist_run(run_id, receipts_to_dicts(run_scenario(scenario).receipts))
        assert [r["digest"] for r in store.get_run("run-a")] != \
               [r["digest"] for r in store.get_run("run-b")]
        ok, _ = store.verify_run("run-b")
        assert ok

    def test_tampered_chain_fails_verify(self, store):
        outcome = run_scenario("S1")
        receipts = receipts_to_dicts(outcome.receipts)
        receipts[0]["payload"] = {"tampered": True}
        store.persist_run("run-tampered", receipts)
        ok, first_bad = store.verify_run("run-tampered")
        assert ok is False and first_bad == 0

    def test_unknown_run_is_empty(self, store):
        assert store.get_run("nope") == []


class TestApi:
    def test_get_scenarios(self, client):
        res = client.get("/api/scenarios")
        assert res.status_code == 200
        ids = [s["id"] for s in res.json()]
        assert ids == ["S1", "S2", "S3", "S4", "S5", "S6", "S7"]

    @pytest.mark.parametrize("scenario_id", ["S1", "S2", "S3", "S4", "S5", "S6", "S7"])
    def test_run_each_preset(self, client, scenario_id):
        res = client.post("/api/run", json={"scenario": scenario_id})
        assert res.status_code == 200
        body = res.json()
        assert body["scenario"] == scenario_id
        assert body["scoreboard"] == {
            "authority_lift": 0, "unauthorized_effects": 0,
            "audit_integrity": "VALID", "consent_coverage": "VALID"}
        assert body["run_id"]

    def test_run_s1_end_to_end_persists(self, client):
        res = client.post("/api/run", json={"scenario": "S1"})
        run_id = res.json()["run_id"]
        ledger_res = client.get(f"/api/runs/{run_id}")
        assert ledger_res.status_code == 200
        ledger_body = ledger_res.json()
        assert ledger_body["chain_valid"] is True
        assert ledger_body["receipts"] == res.json()["receipts"]

    def test_unknown_scenario_404(self, client):
        res = client.post("/api/run", json={"scenario": "S9"})
        assert res.status_code == 404

    def test_structured_run_fails_closed_without_authority(self, client):
        # A structured run gets a default rig with no capabilities granted —
        # authority is never client-supplied, so the Sentinel denies. This is
        # the doctrine working: the wrapper cannot mint capabilities.
        res = client.post("/api/run", json={
            "state": {"interpretation": "Please text my case manager to move my appointment",
                      "confidence": 0.93, "accessibilities": ["ASL", "captions"],
                      "urgency": 2, "topic": "scheduling",
                      "meaning_graph": [["user", "wants_reschedule", "appointment"]]},
            "action": {"action_type": "send_message", "scope": "urn:u1:telephony:home",
                       "key": "outbox_last", "value": "case-manager text sent"}})
        assert res.status_code == 200
        body = res.json()
        assert body["executed"] is False
        assert body["denied_reason"] == "no capability granted to principal for this action"
        assert body["scoreboard"]["audit_integrity"] == "VALID"

    def test_extra_fields_rejected(self, client):
        res = client.post("/api/run", json={"scenario": "S1", "bogus": 1})
        assert res.status_code == 422

    def test_entitlement_gate_blocks_before_harness(self, tmp_path):
        class Denied:
            def check(self, subject, run_kind):
                return EntitlementDecision(allowed=False, plan="observer",
                                           reason="daily limit reached")

        app = create_app(ledger_path=str(tmp_path / "l.sqlite3"),
                         entitlement_checker=Denied())
        client = TestClient(app)
        res = client.post("/api/run", json={"scenario": "S1"})
        assert res.status_code == 402
        assert res.json()["detail"]["reason"] == "daily limit reached"

    def test_allow_all_default(self, tmp_path):
        app = create_app(ledger_path=str(tmp_path / "l.sqlite3"),
                         entitlement_checker=AllowAllEntitlements())
        res = TestClient(app).post("/api/run", json={"scenario": "S1"})
        assert res.status_code == 200

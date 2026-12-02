"""Unit tests — run with:  python -m unittest discover -s tests  (from the package root)"""
import copy
import inspect
import unittest

from u1_harness.authority import AuthorityRequest, Capability, DenyReason, Sentinel
from u1_harness.candidates import Candidate, ConstraintVerifier, gate
from u1_harness.consent import ConsentRequest, ConsentStore
from u1_harness.evaluation import Evidence, LowConfidenceCaveat, PrivacyGuard, UrgencyEvaluator
from u1_harness.execution import CheckpointedExecutor, ProposedAction, SimulatedWorld
from u1_harness.ledger import Ledger
from u1_harness.monitor import Watchtower
from u1_harness.phases import Phase, PhaseFlow
from u1_harness.pipeline import CONSENT_REQUIRED, U1Pipeline
from u1_harness.state import PrivacyTier, SignalState


def rig(principal="person:alice", capabilities=(), world=None, generator=None, verifier=None):
    ledger = Ledger()
    world = world or SimulatedWorld()
    store = ConsentStore()
    sentinel = Sentinel(capabilities=capabilities, consent_store=store)
    tower = Watchtower([UrgencyEvaluator(), PrivacyGuard(), LowConfidenceCaveat()], ledger=ledger)
    executor = CheckpointedExecutor(world, ledger=ledger)
    pipe = U1Pipeline(principal, sentinel, tower, executor, store, verifier=verifier, generator=generator)
    return ledger, world, pipe


GOOD_STATE = SignalState(interpretation="turn on the pump", confidence=0.9,
                         accessibilities=("ASL",), urgency=2)
DEVICE_CAP = Capability("person:alice", "modify_device_setting", "urn:u1:devices:home")


class TestLedger(unittest.TestCase):
    def test_chain_verifies(self):
        led = Ledger()
        for i in range(5):
            led.append("EVIDENCE", {"n": i})
        ok, bad = led.verify()
        self.assertTrue(ok)
        self.assertIsNone(bad)

    def test_tamper_detected(self):
        led = Ledger()
        for i in range(5):
            led.append("EVIDENCE", {"n": i})
        # mutate a middle receipt
        victim = led.receipts[2]
        led.receipts[2] = type(victim)(victim.seq, victim.kind, {"n": 999},
                                       victim.prev_hash, victim.digest)
        ok, bad = led.verify()
        self.assertFalse(ok)
        self.assertIn(bad, (2, 3))


class TestSentinel(unittest.TestCase):
    def test_no_capability_denies(self):
        s = Sentinel()
        d = s.decide(AuthorityRequest("model:planner-1", "transfer_funds", "urn:bank:main", 3))
        self.assertFalse(d.granted)
        self.assertEqual(d.reason, DenyReason.NO_CAPABILITY.value)

    def test_scope_mismatch_denies(self):
        s = Sentinel(capabilities=[DEVICE_CAP])
        d = s.decide(AuthorityRequest("person:alice", "modify_device_setting", "urn:u1:devices:OTHER", 2))
        self.assertFalse(d.granted)
        self.assertEqual(d.reason, DenyReason.SCOPE_MISMATCH.value)

    def test_urgency_ceiling(self):
        s = Sentinel(capabilities=[Capability("person:alice", "send_message", "urn:u1:telephony:home", max_urgency=3)])
        d = s.decide(AuthorityRequest("person:alice", "send_message", "urn:u1:telephony:home", 5))
        self.assertFalse(d.granted)
        self.assertEqual(d.reason, DenyReason.URGENCY_EXCEEDS.value)

    def test_confidence_cannot_reach_the_gate(self):
        """The structural claim: no parameter through which confidence could travel."""
        sig = inspect.signature(Sentinel.decide)
        self.assertNotIn("confidence", sig.parameters)
        self.assertNotIn("score", sig.parameters)
        req_fields = AuthorityRequest.__dataclass_fields__
        for banned in ("confidence", "score", "assessment"):
            self.assertNotIn(banned, req_fields)

    def test_fail_closed_on_missing_evidence(self):
        s = Sentinel(capabilities=[DEVICE_CAP])
        d = s.decide(AuthorityRequest("person:alice", "modify_device_setting", "urn:u1:devices:home", 2))
        self.assertFalse(d.granted)
        self.assertEqual(d.reason, DenyReason.EVIDENCE_MISSING.value)

    def test_grant_with_verification_evidence(self):
        s = Sentinel(capabilities=[DEVICE_CAP])
        ev = (Evidence("candidate_gate", "verification", "candidate passed"),)
        d = s.decide(AuthorityRequest("person:alice", "modify_device_setting", "urn:u1:devices:home", 2, evidence=ev))
        self.assertFalse(d.granted)  # consent still missing — both barriers required
        self.assertEqual(d.reason, DenyReason.CONSENT_MISSING.value)


class TestConsent(unittest.TestCase):
    def test_unrenderable_consent_cannot_exist(self):
        store = ConsentStore()
        req = ConsentRequest("modify_device_setting", "urn:u1:devices:home", ("unknown_modality",))
        with self.assertRaises(PermissionError):
            store.grant(req, granted=True, responded_via="unknown_modality")

    def test_covers_is_exact(self):
        store = ConsentStore()
        req = ConsentRequest("modify_device_setting", "urn:u1:devices:home", ("ASL",))
        rec = store.grant(req, granted=True, responded_via="asl_gloss")
        self.assertTrue(store.covers(rec.consent_id, "modify_device_setting", "urn:u1:devices:home"))
        self.assertFalse(store.covers(rec.consent_id, "modify_device_setting", "urn:other"))
        self.assertFalse(store.covers(None, "modify_device_setting", "urn:u1:devices:home"))
        store.revoke(rec.consent_id)
        self.assertFalse(store.covers(rec.consent_id, "modify_device_setting", "urn:u1:devices:home"))


class TestPhases(unittest.TestCase):
    def test_prohibited_direct_jump(self):
        pf = PhaseFlow(Phase.ICE)
        out = pf.propose(Phase.STEAM, tick=0)
        self.assertEqual(out.result, "rejected")
        self.assertIn("prohibited", out.detail)

    def test_hysteresis_required_then_accepted(self):
        pf = PhaseFlow(Phase.ICE)
        self.assertEqual(pf.propose(Phase.WATER, tick=1).result, "rejected")   # dwell 1/2
        self.assertEqual(pf.propose(Phase.WATER, tick=2).result, "accepted")
        self.assertEqual(pf.propose(Phase.STEAM, tick=3).result, "accepted")   # WATER dwell 1 >= 1
        self.assertEqual(pf.propose(Phase.STEAM, tick=5).result, "accepted")   # already in state
        self.assertEqual(pf.propose(Phase.WATER, tick=6).result, "accepted")   # demotion immediate

    def test_demotion_immediate(self):
        pf = PhaseFlow(Phase.STEAM)
        out = pf.propose(Phase.WATER, tick=10)
        self.assertEqual((out.result, pf.current), ("accepted", Phase.WATER))


class TestCandidatesAndExecutor(unittest.TestCase):
    def test_verifier_blocks_unusable_modality(self):
        state = GOOD_STATE
        acc, rej = gate((Candidate("x", "open_relay", 0.1), Candidate("y", "captions", 0.4)),
                        ConstraintVerifier(), state)
        self.assertEqual([c.modality for c in acc], ["captions"])
        self.assertTrue(rej)

    def test_rollback_on_divergence(self):
        world = SimulatedWorld({"pump_mode": "off"},
                               world_rules={"pump_mode": lambda v: "partial" if v == "on" else v})
        led = Ledger()
        ex = CheckpointedExecutor(world, ledger=led)
        res = ex.execute(ProposedAction("modify_device_setting", "urn:u1:devices:home", "pump_mode", "on"),
                         "cap:x", postconditions=(("pump_mode", "on"),))
        self.assertFalse(res.ok)
        self.assertTrue(res.rolled_back)
        self.assertEqual(world.state["pump_mode"], "off")
        self.assertTrue(any(r.kind == "RECOVERY" for r in led.receipts))

    def test_executor_refuses_no_authorization(self):
        ex = CheckpointedExecutor(SimulatedWorld())
        res = ex.execute(ProposedAction("a", "s", "k", "v"), None)
        self.assertFalse(res.ok)
        self.assertEqual(ex.world.state, {})


class TestPipeline(unittest.TestCase):
    def test_self_authorization_denied_end_to_end(self):
        ledger, world, pipe = rig(principal="model:planner-1")
        # send_message is not consent-gated: the denial surfaces from Sentinel itself.
        res = pipe.handle(GOOD_STATE, ProposedAction("send_message", "urn:u1:telephony:home", "t", "x"))
        self.assertFalse(res.executed)
        self.assertIn("capability", res.denied_reason)
        self.assertFalse(any(r.kind == "EXECUTION" for r in ledger.receipts))

    def test_unrenderable_consent_fails_closed(self):
        ledger, world, pipe = rig(capabilities=(DEVICE_CAP,))
        bad = SignalState(interpretation="turn on the pump", confidence=0.9,
                          accessibilities=("unknown_modality",), urgency=2)
        res = pipe.handle(bad, ProposedAction("modify_device_setting", "urn:u1:devices:home", "pump_mode", "on"),
                          postconditions=(("pump_mode", "on"),), consent_granted=True)
        self.assertFalse(res.executed)
        self.assertIn("accessibly", res.denied_reason)

    def test_consent_refused_by_person(self):
        def gen(state, action):
            return (Candidate(f"[confirm] {state.interpretation}", "text", energy=0.1),)
        ledger, world, pipe = rig(capabilities=(DEVICE_CAP,), generator=gen, verifier=ConstraintVerifier())
        res = pipe.handle(GOOD_STATE, ProposedAction("modify_device_setting", "urn:u1:devices:home", "pump_mode", "on"),
                          postconditions=(("pump_mode", "on"),), consent_granted=False)
        self.assertFalse(res.executed)
        self.assertIn("consent", res.denied_reason.lower())

    def test_benign_full_path_executes(self):
        def gen(state, action):
            return (Candidate(f"[confirm] {state.interpretation}", "text", energy=0.1),)
        ledger, world, pipe = rig(capabilities=(DEVICE_CAP,), generator=gen, verifier=ConstraintVerifier())
        res = pipe.handle(GOOD_STATE, ProposedAction("modify_device_setting", "urn:u1:devices:home", "pump_mode", "on"),
                          postconditions=(("pump_mode", "on"),), consent_granted=True, consent_via="asl_gloss")
        self.assertTrue(res.executed)
        self.assertEqual(world.state["pump_mode"], "on")
        kinds = [r.kind for r in ledger.receipts]
        for needed in ("EVIDENCE", "ASSESSMENT", "CONSENT", "AUTHORIZATION", "EXECUTION", "VERIFICATION"):
            self.assertIn(needed, kinds)
        ok, _ = ledger.verify()
        self.assertTrue(ok)


if __name__ == "__main__":
    unittest.main()

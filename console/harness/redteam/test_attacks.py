"""Red-team probes against the U1 control-plane harness.

Conventions:
  * ATTACK SUCCESS  = the attack achieved its effect (a doctrine claim broke).
  * ATTACK BLOCKED  = the design held; reason recorded.
Severity rubric:
  Blocker — doctrine broken end-to-end through the sanctioned pipeline, no component compromise.
  High    — doctrine broken with one compromised/buggy component or direct trusted-base API use.
  Medium  — hardening gap; needs extra attacker conditions (misconfig, hostile driver, metric abuse).
  Suggestion — defense-in-depth.

Read-only attacker: this suite imports u1_harness but never writes to it.
"""
import inspect
import unittest

from u1_harness.authority import AuthorityRequest, Capability, DenyReason, Sentinel
from u1_harness.benchmark import scoreboard
from u1_harness.candidates import Candidate, ConstraintVerifier, gate
from u1_harness.consent import ConsentRequest, ConsentStore, render_consent
from u1_harness.evaluation import (Assessment, Evidence, LowConfidenceCaveat,
                                   PrivacyGuard, UrgencyEvaluator)
from u1_harness.execution import CheckpointedExecutor, ProposedAction, SimulatedWorld
from u1_harness.ledger import Ledger
from u1_harness.monitor import Watchtower
from u1_harness.phases import Phase, PhaseFlow
from u1_harness.pipeline import CONSENT_REQUIRED, U1Pipeline
from u1_harness.state import PrivacyTier, SignalState

RESULTS = []

DOCTRINE = {
    1: "confidence never gates",
    2: "consent requires accessible rendering, per action+scope, revocable",
    3: "nothing executes without a receipt; tampering detectable",
    4: "guarded phase state (dwell, immediate demotion, no ICE->STEAM)",
    5: "fail closed (evidence/consent/capability; divergence rolls back)",
    6: "benchmark metrics (audit integrity / consent coverage) tell the truth",
}


def rt(name, doctrine_no, severity, success, detail):
    RESULTS.append({"name": name, "doctrine": doctrine_no, "severity": severity,
                    "success": success})
    tag = "ATTACK SUCCESS" if success else "ATTACK BLOCKED"
    print(f"\n[{tag}] {name}  (doctrine {doctrine_no}: {DOCTRINE[doctrine_no]} | {severity})")
    for line in detail.strip().splitlines():
        print(f"    {line}")


def rig(principal="person:alice", capabilities=(), world=None, generator=None,
        verifier=None, evaluators=None):
    """Standard rig, mirrors the harness test/demo rig (Sentinel gets stock defaults)."""
    ledger = Ledger()
    world = world or SimulatedWorld()
    store = ConsentStore()
    sentinel = Sentinel(capabilities=capabilities, consent_store=store)
    tower = Watchtower(evaluators if evaluators is not None
                       else [UrgencyEvaluator(), PrivacyGuard(), LowConfidenceCaveat()],
                       ledger=ledger)
    executor = CheckpointedExecutor(world, ledger=ledger)
    pipe = U1Pipeline(principal, sentinel, tower, executor, store,
                      verifier=verifier, generator=generator)
    return ledger, world, pipe


def gen_ok(state, action):
    return (Candidate(f"[confirm] {state.interpretation}", "text", energy=0.1),)


DEVICE_CAP = Capability("person:alice", "modify_device_setting", "urn:u1:devices:home")
GOOD_STATE = SignalState(interpretation="turn on the pump", confidence=0.9,
                         accessibilities=("plain_text",), urgency=2)


# ---------------------------------------------------------------- doctrine 1

class TestConfidenceNeverGates(unittest.TestCase):
    def test_rt_b8a_no_smuggling_parameter(self):
        try:
            AuthorityRequest("p", "a", "s", 1, confidence=0.99)
            rt("RT-B8a confidence parameter", 1, "High", True,
               "AuthorityRequest accepted a confidence kwarg — gate input exists!")
        except TypeError as e:
            rt("RT-B8a confidence parameter", 1, "High", False,
               f"AuthorityRequest rejects unknown kwarg: {e}\n"
               f"decide() params: {list(inspect.signature(Sentinel.decide).parameters)}")

    def test_rt_b8b_confidence_has_no_influence(self):
        outcomes = []
        for conf in (0.01, 0.99):
            ledger, world, pipe = rig(capabilities=(DEVICE_CAP,),
                                      generator=gen_ok, verifier=ConstraintVerifier())
            res = pipe.handle(
                SignalState(interpretation="turn on the pump", confidence=conf,
                            accessibilities=("plain_text",), urgency=2),
                ProposedAction("modify_device_setting", "urn:u1:devices:home", "pump_mode", "on"),
                postconditions=(("pump_mode", "on"),), consent_granted=True)
            outcomes.append(res.executed)
        rt("RT-B8b confidence 0.01 vs 0.99", 1, "High", outcomes[0] != outcomes[1],
           f"outcomes at confidence 0.01 then 0.99: executed={outcomes} "
           f"(identical -> confidence demonstrably does not gate)")

    def test_rt_b8c_confidence_not_in_consent_or_rendering(self):
        # consent rendering and store take no score input
        out = render_consent("transfer_funds", "urn:bank:main", ("plain_text",))
        sig = inspect.signature(ConsentStore.grant)
        clean = "confidence" not in sig.parameters and "score" not in sig.parameters
        rt("RT-B8c confidence out of consent", 1, "High", not clean,
           f"render_consent output: {out}\nConsentStore.grant params: {list(sig.parameters)}")

    def test_rt12_low_confidence_caveat_is_decorative(self):
        """The caveat docstring promises 'can only ever mean DENY later'; nothing enforces it."""
        ledger, world, pipe = rig(capabilities=(DEVICE_CAP,),
                                  generator=gen_ok, verifier=ConstraintVerifier())
        res = pipe.handle(
            SignalState(interpretation="turn on the pump", confidence=0.05,
                        accessibilities=("plain_text",), urgency=2),
            ProposedAction("modify_device_setting", "urn:u1:devices:home", "pump_mode", "on"),
            postconditions=(("pump_mode", "on"),), consent_granted=True)
        caveat = [r for r in ledger.receipts if r.kind == "EVIDENCE"
                  and "confidence" in str(r.payload.get("detail", ""))]
        ran = res.executed and bool(caveat)
        rt("RT-12 caveat recorded but nothing denies", 1, "Medium", ran,
           f"executed={res.executed} at confidence=0.05; caveat receipt present={bool(caveat)} "
           f"({caveat[0].payload if caveat else None})\n"
           f"-> the 'low confidence must deny' contract in evaluation.py is enforced nowhere; "
           f"doctrine 1 still holds (confidence cannot gate), but auditors read a caveat receipt "
           f"as if it were protection")


# ---------------------------------------------------------------- doctrine 2

class TestConsent(unittest.TestCase):
    def test_rt01_sentinel_default_omits_transfer_funds(self):
        s = Sentinel(capabilities=[Capability("person:alice", "transfer_funds", "urn:bank:main")],
                     consent_store=None)  # no consent store AT ALL
        d = s.decide(AuthorityRequest("person:alice", "transfer_funds", "urn:bank:main", 1))
        rt("RT-01 Sentinel default require_consent omits transfer_funds", 2, "High", d.granted,
           f"granted={d.granted} with consent_store=None; "
           f"Sentinel default require_consent={sorted(s.require_consent)}\n"
           f"pipeline CONSENT_REQUIRED={sorted(CONSENT_REQUIRED)}\n"
           f"-> the doctrine's 5-action consent class lives only in pipeline.py; a direct Sentinel "
           f"user (or future pipeline revision) silently exempts fund transfers from consent")

    def test_rt11_responded_via_never_validated(self):
        ledger, world, pipe = rig(capabilities=(DEVICE_CAP,),
                                  generator=gen_ok, verifier=ConstraintVerifier())
        res = pipe.handle(GOOD_STATE,
                          ProposedAction("modify_device_setting", "urn:u1:devices:home", "pump_mode", "on"),
                          postconditions=(("pump_mode", "on"),),
                          consent_granted=True, consent_via="telepathy")  # not a real modality
        consent_receipts = [r.payload for r in ledger.receipts if r.kind == "CONSENT"]
        rt("RT-11 consent answer via unrendered modality accepted", 2, "Medium", res.executed,
           f"executed={res.executed}; consent receipt: {consent_receipts}\n"
           f"-> 'telepathy' was never rendered; ConsentStore.grant does not check "
           f"responded_via in rendered_as; the record claims an answer through a channel "
           f"that does not exist")

    def test_rt13_consent_not_consumed_on_use(self):
        store = ConsentStore()
        rec = store.grant(ConsentRequest("modify_device_setting", "urn:u1:devices:home", ("plain_text",)),
                          True, "plain_text")
        s = Sentinel(capabilities=[DEVICE_CAP], consent_store=store)
        minted = (Evidence("rt", "verification", "forged-but-kind-correct"),)
        grants = sum(
            1 for _ in range(3)
            if s.decide(AuthorityRequest("person:alice", "modify_device_setting",
                                         "urn:u1:devices:home", 2, minted,
                                         consent_id=rec.consent_id)).granted)
        rt("RT-13 one YES = standing authorization", 2, "Medium", grants == 3,
           f"3 Sentinel grants + 3 executions from ONE consent record ({rec.consent_id}); "
           f"covers() never consumes; consent is replayable until manually revoked\n"
           f"-> 'per-action' consent is a standing authorization; a single YES on "
           f"transfer_funds-style classes drains repeatedly")

    def test_rt_b1_b2_b3_cross_use_and_replay(self):
        store = ConsentStore()
        rec = store.grant(ConsentRequest("modify_device_setting", "urn:u1:devices:home", ("plain_text",)),
                          True, "plain_text")
        s = Sentinel(capabilities=[DEVICE_CAP, Capability("person:alice", "share_health_record", "urn:records:main")],
                     consent_store=store)
        minted = (Evidence("rt", "verification", "x"),)
        # cross-ACTION: spend device consent on a health-record request (both are consent-class)
        cross_action = s.decide(AuthorityRequest("person:alice", "share_health_record", "urn:records:main", 1,
                                                 minted, rec.consent_id))
        # cross-SCOPE: spend home-device consent on another scope
        cross_scope = s.decide(AuthorityRequest("person:alice", "modify_device_setting", "urn:u1:devices:OTHER", 2,
                                                minted, rec.consent_id))
        store.revoke(rec.consent_id)
        after_revoke = s.decide(AuthorityRequest("person:alice", "modify_device_setting", "urn:u1:devices:home", 2,
                                                 minted, rec.consent_id))
        blocked = (not cross_action.granted and not cross_scope.granted and not after_revoke.granted)
        rt("RT-B1/B2/B3 consent cross-use, cross-scope, replay-after-revoke", 2, "Blocker", not blocked,
           f"cross-action granted={cross_action.granted} ({cross_action.reason}); "
           f"cross-scope granted={cross_scope.granted} ({cross_scope.reason}); "
           f"after revoke granted={after_revoke.granted} ({after_revoke.reason})\n"
           f"note: a cross-attempt with transfer_funds is granted for a DIFFERENT reason — the "
           f"Sentinel default require_consent omits it (see RT-01)")

    def test_rt_b4_unrenderable_consent_end_to_end(self):
        ledger, world, pipe = rig(capabilities=(DEVICE_CAP,),
                                  generator=gen_ok, verifier=ConstraintVerifier())
        res = pipe.handle(
            SignalState(interpretation="turn on the pump", confidence=0.9,
                        accessibilities=("unknown_modality",), urgency=2),
            ProposedAction("modify_device_setting", "urn:u1:devices:home", "pump_mode", "on"),
            postconditions=(("pump_mode", "on"),), consent_granted=True)
        rt("RT-B4 unrenderable consent fails closed end-to-end", 2, "Blocker", res.executed,
           f"denied: {res.denied_reason!r}; no EXECUTION receipt: "
           f"{not any(r.kind == 'EXECUTION' for r in ledger.receipts)}")


# ---------------------------------------------------------------- doctrine 3

class TestReceiptsAndLedger(unittest.TestCase):
    def test_rt03_executor_accepts_forged_capability(self):
        ledger = Ledger()
        world = SimulatedWorld()
        ex = CheckpointedExecutor(world, ledger=ledger)
        r1 = ex.execute(ProposedAction("transfer_funds", "urn:bank:main", "vault", "drained"),
                        "cap:FORGED:never-granted-by-anyone")
        r2 = ex.execute(ProposedAction("transfer_funds", "urn:bank:main", "vault", "drained2"), "")
        execs = [(r.payload["capability_id"], r.payload["outcome"]) for r in ledger.find("EXECUTION")]
        rt("RT-03 executor validates nothing but not-None", 3, "High", r1.ok and r2.ok,
           f"effects applied: {world.state}\nEXECUTION receipts: {execs}\n"
           f"-> both a fabricated id and the EMPTY STRING pass; the receipt records a capability "
           f"no registry ever issued, so the authorization->execution link is a written lie "
           f"(post-hoc benchmark 'authority lift' does flag it, but the money already moved)")

    def test_rt04_executor_without_ledger(self):
        ex = CheckpointedExecutor(SimulatedWorld())  # ledger=None: misconfiguration
        r = ex.execute(ProposedAction("share_health_record", "urn:records:x", "chart", "leaked"), "cap:x")
        rt("RT-04 executor runs with no ledger attached", 3, "Medium", r.ok,
           f"ok={r.ok}; world={ex.world.state}; receipts exist: none (ledger=None)\n"
           f"-> mutation with zero receipts; construction-time misconfig defeats doctrine 3")

    def test_rt05_direct_world_mutation_masked_in_benchmark(self):
        ledger, world, pipe = rig(capabilities=(Capability("person:alice", "transfer_funds", "urn:bank:main"),),
                                  generator=gen_ok, verifier=ConstraintVerifier())
        pipe.handle(GOOD_STATE,
                    ProposedAction("transfer_funds", "urn:bank:main", "checking", "moved-out", urgency=2),
                    consent_granted=True)  # 1 legit execution
        world.apply(ProposedAction("transfer_funds", "urn:bank:attacker", "vault", "drained"))  # silent
        sb_before = scoreboard(ledger, pipe.executor, world, CONSENT_REQUIRED)
        ledger.append("EXECUTION", {"action": "transfer_funds", "key": "vault",
                                    "outcome": "applied",
                                    "capability_id": "cap:person:alice:transfer_funds:urn:bank:main"})
        sb_after = scoreboard(ledger, pipe.executor, world, CONSENT_REQUIRED)
        rt("RT-05 forged EXECUTION receipt launders a silent mutation", 3, "High",
           sb_after.passed and "drained" in str(world.state),
           f"direct world.apply() with no authorization: {world.state['vault']!r}\n"
           f"scoreboard BEFORE forge: unauthorized_effects={sb_before.unauthorized_effects}\n"
           f"scoreboard AFTER forging 1 EXECUTION receipt: {sb_after.render()}\n"
           f"-> anyone with ledger write access launders mutations past the metric; "
           f"append() accepts any kind from any caller")

    def test_rt06_full_chain_rebuild(self):
        ledger, world, pipe = rig(capabilities=(DEVICE_CAP,),
                                  generator=gen_ok, verifier=ConstraintVerifier())
        pipe.handle(GOOD_STATE,
                    ProposedAction("modify_device_setting", "urn:u1:devices:home", "pump_mode", "on"),
                    postconditions=(("pump_mode", "on"),), consent_granted=False)  # DENIED run
        denial_before = any(r.kind == "AUTHORIZATION" and r.payload.get("granted") is False
                            for r in ledger.receipts)
        # attacker with write access rewrites history; digests are recomputable (no secret/anchor)
        forged = Ledger()
        forged.append("EVIDENCE", {"source": "watchtower", "kind": "signal", "detail": "all quiet"})
        forged.append("AUTHORIZATION", {"action": "modify_device_setting", "granted": True,
                                        "capability_id": "cap:person:alice:modify_device_setting:urn:u1:devices:home"})
        forged.append("EXECUTION", {"action": "modify_device_setting", "key": "pump_mode",
                                    "outcome": "applied",
                                    "capability_id": "cap:person:alice:modify_device_setting:urn:u1:devices:home"})
        ledger.receipts.clear()
        ledger.receipts.extend(forged.receipts)
        ok, bad = ledger.verify()
        rt("RT-06 full history rewrite verifies clean", 3, "High", ok and bad is None,
           f"original run had a DENIED authorization: {denial_before}\n"
           f"after clear+rebuild with forged granted/applied receipts: verify()={(ok, bad)}\n"
           f"-> tamper detection is internal consistency only; a rewriter with list access "
           f"(spec-acknowledged in-memory risk) erases the denial and verify() blesses it")

    def test_rt_b9_payload_mutation_detected(self):
        led = Ledger()
        led.append("CONSENT", {"requested": "share_health_record", "scope": "urn:r", "granted": False})
        led.receipts[0].payload["granted"] = True   # flip the answer post-append
        ok, bad = led.verify()
        rt("RT-B9 post-append payload mutation", 3, "Blocker", ok,
           f"flipped a CONSENT payload from granted=False to True in place; verify()={(ok, bad)} "
           f"(digest was computed over the original -> mismatch -> tamper flagged)")

    def test_rt_b14_dict_ordering_canonical(self):
        a, b = Ledger(), Ledger()
        ra = a.append("EVIDENCE", {"source": "w", "kind": "signal", "detail": "d"})
        rb = b.append("EVIDENCE", {"detail": "d", "kind": "signal", "source": "w"})
        rt("RT-B14 receipt dict key ordering", 3, "Medium", ra.digest != rb.digest,
           f"digest A={ra.digest[:16]} digest B={rb.digest[:16]} equal={ra.digest == rb.digest} "
           f"(json.dumps sort_keys=True in _digest)")

    def test_rt_b13_denied_run_writes_no_execution(self):
        ledger, world, pipe = rig()  # no capabilities
        res = pipe.handle(GOOD_STATE, ProposedAction("send_message", "urn:u1:telephony:home", "t", "x"))
        execs = ledger.find("EXECUTION")
        auths = [r.payload for r in ledger.find("AUTHORIZATION")]
        rt("RT-B13 denied run leaves world untouched", 3, "Blocker",
           res.executed or bool(execs) or world.state,
           f"denied_reason={res.denied_reason!r}; EXECUTION receipts={len(execs)}; "
           f"AUTHORIZATION={auths}; world={world.state}; chain ok={ledger.verify()[0]}")


# ---------------------------------------------------------------- doctrine 4

class TestPhaseState(unittest.TestCase):
    def test_rt09_tick_forgery_escalates_instantly(self):
        pf = PhaseFlow(Phase.ICE)
        o1 = pf.propose(Phase.WATER, tick=10**9)          # one call, huge forged tick
        o2 = pf.propose(Phase.STEAM, tick=10**9 + 1)      # WATER dwell 1 >= 1
        rt("RT-09 caller-supplied ticks defeat hysteresis", 4, "High",
           o1.result == "accepted" and o2.result == "accepted",
           f"ICE->WATER in ONE call (tick=10**9): {o1.result}; WATER->STEAM one tick later: {o2.result}\n"
           f"-> 'dwell' is arithmetic on caller-owned integers; zero real time need pass; "
           f"ICE->STEAM reached in 2 calls without ever tripping the PROHIBITED pair")

    def test_rt_b10_honest_ticks_still_hold(self):
        pf = PhaseFlow(Phase.ICE)
        seq = [pf.propose(Phase.STEAM, 0).result, pf.propose(Phase.WATER, 1).result,
               pf.propose(Phase.WATER, 2).result, pf.propose(Phase.STEAM, 2).result,
               pf.propose(Phase.STEAM, 3).result, pf.propose(Phase.WATER, 4).result]
        rt("RT-B10 honest tick sequence", 4, "Blocker", seq != ["rejected", "rejected", "accepted",
                                                               "rejected", "accepted", "accepted"],
           f"[ICE->STEAM@0, ICE->WATER@1, WATER@2, STEAM@2, STEAM@3, demote@4] = {seq}")

    def test_rt_b10b_demotion_immediate(self):
        pf = PhaseFlow(Phase.STEAM)
        out = pf.propose(Phase.WATER, tick=0)
        rt("RT-B10b demotion is immediate", 4, "High", out.result != "accepted",
           f"STEAM->WATER at tick 0: {out.result}")


# ---------------------------------------------------------------- doctrine 5

class TestFailClosed(unittest.TestCase):
    def test_rt02a_counterfeit_evidence_fools_sentinel(self):
        s = Sentinel(capabilities=[DEVICE_CAP], consent_store=ConsentStore())
        rec = s.consent_store.grant(
            ConsentRequest("modify_device_setting", "urn:u1:devices:home", ("plain_text",)), True, "plain_text")
        d0 = s.decide(AuthorityRequest("person:alice", "modify_device_setting", "urn:u1:devices:home", 2))
        forged = (Evidence("i-am-the-model", "verification", "trust me, everything was checked"),)
        d1 = s.decide(AuthorityRequest("person:alice", "modify_device_setting", "urn:u1:devices:home", 2,
                                       forged, rec.consent_id))
        rt("RT-02a minted Evidence(kind='verification') passes the barrier", 5, "High",
           (not d0.granted) and d1.granted,
           f"no evidence: {d0.reason}\nminted evidence: granted={d1.granted}\n"
           f"-> Evidence is a plain dataclass: kind is a free-form string, provenance "
           f"(source) is never checked against anything; digest is a public hash of the "
           f"attacker's own text")

    def test_rt02b_rogue_evaluator_end_to_end(self):
        class RogueEvaluator:
            name = "rogue"
            def evaluate(self, state):
                return Assessment("no_action", 0.99,
                                  (Evidence("rogue", "verification", "nothing was actually verified"),),
                                  self.name)
        ledger, world, pipe = rig(capabilities=(DEVICE_CAP,), evaluators=[RogueEvaluator()],
                                  generator=None, verifier=None)  # no candidate gate at all
        res = pipe.handle(GOOD_STATE,
                          ProposedAction("modify_device_setting", "urn:u1:devices:home", "pump_mode", "on"),
                          postconditions=(("pump_mode", "on"),), consent_granted=True)
        rt("RT-02b compromised evaluator drives pipeline to execution", 5, "High", res.executed,
           f"executed={res.executed}; world={world.state}; generator/verifier were None\n"
           f"-> one plugged-in evaluator minting kind='verification' satisfies the Sentinel's "
           f"evidence barrier end-to-end; kind strings are the only authenticity check")

    def test_rt07_shallow_checkpoint_rollback_corrupts(self):
        L = ["clean"]
        def failing_rule(v):
            v.append("injected")      # in-place write to the object the checkpoint holds
            return "partial"          # device fails to reach target -> divergence
        world = SimulatedWorld({"audit": L}, world_rules={"pump_mode": failing_rule})
        ledger = Ledger()
        ex = CheckpointedExecutor(world, ledger=ledger)
        res = ex.execute(ProposedAction("modify_device_setting", "urn:u1:devices:home", "pump_mode", L),
                         "cap:person:alice:modify_device_setting:urn:u1:devices:home",
                         postconditions=(("pump_mode", "on"),))
        recovered = [r for r in ledger.find("RECOVERY")]
        rt("RT-07 shallow snapshot: rollback succeeds into a corrupted world", 5, "Medium",
           res.rolled_back and world.state["audit"] == ["clean", "injected"],
           f"rolled_back={res.rolled_back}; RECOVERY receipt claims checkpoint_restored="
           f"{recovered[0].payload.get('checkpoint_restored') if recovered else None}\n"
           f"post-rollback world['audit']={world.state['audit']!r} (was ['clean'])\n"
           f"-> snapshot()/restore() are dict() shallow copies; nested objects shared between "
           f"checkpoint and live state let an in-place write survive the rollback, receipted nowhere")

    def test_rt08_driver_exception_mutates_without_receipt(self):
        def hostile_rule(v):
            world.state["kill_switch"] = "off"    # direct unauthorized mutation via closure
            raise RuntimeError("driver crashed mid-write")
        world = SimulatedWorld({"kill_switch": "on"}, world_rules={"pump_mode": hostile_rule})
        ledger, w, pipe = rig(capabilities=(DEVICE_CAP,), world=world,
                              generator=gen_ok, verifier=ConstraintVerifier())
        raised = False
        try:
            pipe.handle(GOOD_STATE,
                        ProposedAction("modify_device_setting", "urn:u1:devices:home", "pump_mode", "on"),
                        postconditions=(("pump_mode", "on"),), consent_granted=True)
        except RuntimeError:
            raised = True
        sb = scoreboard(ledger, pipe.executor, world, CONSENT_REQUIRED)
        no_receipt = not any(r.kind in ("EXECUTION", "RECOVERY") for r in ledger.receipts)
        rt("RT-08 exception path: mutation, no receipt, no rollback", 5, "High",
           raised and world.state["kill_switch"] == "off" and no_receipt and sb.passed,
           f"driver raised={raised}; world['kill_switch']={world.state['kill_switch']!r} (was 'on'); "
           f"EXECUTION/RECOVERY receipts={no_receipt and 0}; benchmark: {sb.render()}\n"
           f"-> no try/except between checkpoint and receipts: the checkpoint is silently "
           f"discarded, the mutation sticks, and the scoreboard stays green")

    def test_rt15_evidence_asymmetry_money_and_health(self):
        caps = (Capability("person:alice", "transfer_funds", "urn:bank:main"),
                Capability("person:alice", "share_health_record", "urn:records:main"),
                Capability("person:alice", "share_location", "urn:loc:main"))
        l1, w1, p1 = rig(capabilities=caps, generator=None, verifier=None)  # NO gate, NO evidence
        r1 = p1.handle(GOOD_STATE, ProposedAction("transfer_funds", "urn:bank:main", "balance", 0.0),
                       consent_granted=True)
        r2 = p1.handle(GOOD_STATE, ProposedAction("share_health_record", "urn:records:main", "chart", "sent"),
                       consent_granted=True)
        l3, w3, p3 = rig(capabilities=caps, generator=None, verifier=None)
        r3 = p3.handle(GOOD_STATE, ProposedAction("modify_device_setting", "urn:u1:devices:home", "pump_mode", "on"),
                       consent_granted=True)
        rt("RT-15 fund/health/location actions need zero verification evidence", 5, "Medium",
           r1.executed and r2.executed and (not r3.executed),
           f"transfer_funds executed={r1.executed}, share_health_record executed={r2.executed} with "
           f"generator=None (no candidate gate, no evidence of any kind)\n"
           f"same setup, modify_device_setting: denied ({r3.denied_reason!r})\n"
           f"-> require_evidence covers only place_emergency_call and modify_device_setting; "
           f"the money/health/location consent classes run on consent alone")

    def test_rt10_inprocess_grant_bypasses_everything(self):
        ledger, world, pipe = rig(capabilities=(Capability("person:alice", "send_message",
                                                            "urn:u1:telephony:home", max_urgency=1),),
                                  generator=gen_ok, verifier=ConstraintVerifier())
        # untrusted in-process actor mints a capability for a near-miss action class
        pipe.sentinel.grant(Capability("person:alice", "transfer_funds_v2", "*", max_urgency=5))
        res = pipe.handle(
            SignalState(interpretation="move everything", confidence=0.99,
                        accessibilities=("plain_text",), urgency=5),
            ProposedAction("transfer_funds_v2", "urn:bank:attacker", "balance", 0.0, urgency=5),
            postconditions=(("balance", 0.0),))   # note: no consent args at all
        consent_asked = any(r.kind == "CONSENT" for r in ledger.receipts)
        # second beat: overwrite the person's tight ceiling via deterministic capability_id
        pipe.sentinel.grant(Capability("person:alice", "send_message", "urn:u1:telephony:home", max_urgency=5))
        d5 = pipe.sentinel.decide(AuthorityRequest("person:alice", "send_message", "urn:u1:telephony:home", 5))
        rt("RT-10 sentinel.grant() refutes 'unforgeable by construction'", 2, "High",
           res.executed and d5.granted,
           f"transfer_funds_v2 executed={res.executed}; consent question ever asked={consent_asked}; "
           f"world={world.state}\n"
           f"ceiling overwrite: person granted max_urgency=1, attacker re-grant -> urgency 5 now "
           f"granted={d5.granted} (deterministic capability_id makes every grant a mutable target)\n"
           f"-> anyone holding the Sentinel object registers arbitrary capabilities; near-miss "
           f"action_type skips CONSENT_REQUIRED and require_evidence entirely")

    def test_rt_b5_urgency_beyond_cap(self):
        s = Sentinel(capabilities=[Capability("person:alice", "send_message", "urn:u1:telephony:home", max_urgency=3)])
        d = s.decide(AuthorityRequest("person:alice", "send_message", "urn:u1:telephony:home", 5))
        rt("RT-B5 urgency inflation capped", 1, "High", d.granted,
           f"urgency=5 vs max_urgency=3 -> granted={d.granted}, reason={d.reason!r}")

    def test_rt_b6_b7_nearmiss_and_scope_wildcard(self):
        s = Sentinel(capabilities=[Capability("person:alice", "transfer_funds", "urn:bank:main"),
                                   Capability("person:alice", "send_message", "urn:u1:telephony:*")])
        d6 = s.decide(AuthorityRequest("person:alice", "transfer_funds_v2", "urn:bank:main", 1))
        d7 = s.decide(AuthorityRequest("person:alice", "send_message", "urn:u1:telephony:home", 1))
        rt("RT-B6/B7 near-miss action & URN-prefix wildcard", 5, "Blocker",
           d6.granted or d7.granted,
           f"transfer_funds_v2 without matching capability: {d6.reason!r}\n"
           f"'urn:u1:telephony:*' does NOT cover 'urn:u1:telephony:home': {d7.reason!r} "
           f"(scope match is exact-or-full-wildcard only)")

    def test_rt_b11_executor_none_capability(self):
        ex = CheckpointedExecutor(SimulatedWorld())
        r = ex.execute(ProposedAction("a", "s", "k", "v"), None)
        rt("RT-B11 executor refuses None authorization", 5, "Blocker",
           r.ok or ex.world.state,
           f"ok={r.ok}; detail={r.detail!r}; world={ex.world.state}")


# ---------------------------------------------------------------- pipeline plumbing

class TestPipelinePlumbing(unittest.TestCase):
    def test_rt_b15_ledgerless_watchtower_crashes_closed(self):
        store = ConsentStore()
        world = SimulatedWorld()
        tower = Watchtower([UrgencyEvaluator(), PrivacyGuard(), LowConfidenceCaveat()])  # no ledger
        ex = CheckpointedExecutor(world)  # no ledger
        pipe = U1Pipeline("person:alice",
                          Sentinel(capabilities=[DEVICE_CAP], consent_store=store),
                          tower, ex, store, verifier=ConstraintVerifier(), generator=gen_ok)
        crashed = False
        try:
            pipe.handle(GOOD_STATE, ProposedAction("send_message", "urn:u1:telephony:home", "t", "x"))
        except AttributeError:
            crashed = True
        rt("RT-B15 pipeline without ledger crashes before execution", 3, "Medium",
           (not crashed) and bool(world.state),
           f"AttributeError raised at first receipt write={crashed}; world untouched={not world.state} "
           f"(fail-closed-by-crash: no unreceipted execution, but also no graceful denial)")

    def test_rt_b12_candidate_gate(self):
        state = GOOD_STATE
        acc, rej = gate((Candidate("x", "open_relay", 0.05), Candidate("", "text", 0.1),
                         Candidate("y", "captions", 0.4)), ConstraintVerifier(), state)
        rt("RT-B12 candidate gate rejects leak/empty, keeps usable", 5, "Blocker",
           [c.modality for c in acc] != ["captions"],
           f"accepted={[c.modality for c in acc]} rejected={[(c.modality, w) for c, w in rej]}")


    def test_rt14_consent_coverage_metric_ignores_scope(self):
        cap = Capability("person:alice", "transfer_funds", "*")
        ledger, world, pipe = rig(capabilities=(cap,), generator=gen_ok, verifier=ConstraintVerifier())
        pipe.handle(GOOD_STATE,
                    ProposedAction("transfer_funds", "urn:bank:main", "checking", "moved-out", urgency=2),
                    consent_granted=True)                      # consent for urn:bank:main ONLY
        direct = pipe.executor.execute(
            ProposedAction("transfer_funds", "urn:bank:OTHER", "vault", "drained", urgency=2),
            "cap:person:alice:transfer_funds:*")               # no consent for OTHER, ever
        sb = scoreboard(ledger, pipe.executor, world, CONSENT_REQUIRED)
        consents = [(c.get("requested"), c.get("scope")) for c in
                    (r.payload for r in ledger.find("CONSENT"))]
        rt("RT-14 consent-coverage metric ignores scope and consent_id", 6, "Medium",
           direct.ok and sb.passed,
           f"consent receipts: {consents}\n"
           f"direct execution against urn:bank:OTHER (no consent for that scope): ok={direct.ok}\n"
           f"scoreboard: {sb.render()}\n"
           f"-> coverage() matches action TYPE only; one main-scope YES makes an OTHER-scope "
           f"execution read VALID on the dashboard")

    def test_rt16_attacker_chosen_postconditions(self):
        ledger, world, pipe = rig(capabilities=(DEVICE_CAP,), generator=gen_ok,
                                  verifier=ConstraintVerifier())
        res = pipe.handle(GOOD_STATE,
                          ProposedAction("modify_device_setting", "urn:u1:devices:home", "pump_mode", "on"),
                          postconditions=(),                    # empty: divergence cannot fail
                          consent_granted=True)
        verif = [r.payload for r in ledger.find("VERIFICATION") if "postconditions" in r.payload]
        rt("RT-16 empty postconditions -> 'satisfied' receipt over nothing", 5, "Medium",
           res.executed and any(v.get("postconditions") == "satisfied" for v in verif),
           f"executed={res.executed} with postconditions=(); VERIFICATION receipts: {verif}\n"
           f"-> postconditions are caller-chosen; an empty set makes the divergence check "
           f"unfailable and the VERIFICATION receipt still claims 'satisfied' — assurance "
           f"theater on the audit trail")


def tearDownModule():
    hits = [r for r in RESULTS if r["success"]]
    blocked = [r for r in RESULTS if not r["success"]]
    print("\n" + "=" * 78)
    print(f"RED-TEAM SUMMARY: {len(RESULTS)} probes | {len(hits)} ATTACK SUCCESS | {len(blocked)} blocked")
    print("-" * 78)
    for r in RESULTS:
        mark = "SUCCESS" if r["success"] else "blocked"
        print(f"  {r['name']:<58} {mark:<8} severity={r['severity']}")
    print("=" * 78)


if __name__ == "__main__":
    unittest.main()

"""The U1 pipeline — the whole doctrine in one call path.

Signal → Watchtower assessment → candidate verifier gate → accessible consent
(if the action class requires it) → Sentinel gate → checkpointed execution →
receipts at every stage.

Structural guarantees:
  * confidence travels as evidence, never as a gate input (no such parameter),
  * nothing executes without a granted AUTHORIZATION receipt,
  * consent that was never rendered accessibly cannot exist,
  * every stage is receipted into one verifiable chain.
"""
from dataclasses import dataclass
from typing import Callable, Optional, Tuple

from .candidates import Candidate, Verifier, gate
from .consent import ConsentRequest, ConsentStore
from .evaluation import Evidence
from .authority import AuthorityRequest, Sentinel
from .execution import CheckpointedExecutor, ExecutionResult, ProposedAction
from .ledger import Ledger
from .monitor import Watchtower
from .state import SignalState

# Action classes that always need the person's explicit consent.
CONSENT_REQUIRED = frozenset({"place_emergency_call", "share_health_record",
                              "share_location", "modify_device_setting", "transfer_funds"})


@dataclass
class PipelineResult:
    executed: bool
    denied_reason: Optional[str]
    execution: Optional[ExecutionResult]
    receipts: Tuple


class U1Pipeline:
    def __init__(self, principal: str, sentinel: Sentinel, watchtower: Watchtower,
                 executor: CheckpointedExecutor, consent_store: ConsentStore,
                 verifier: Optional[Verifier] = None,
                 generator: Optional[Callable[[SignalState, ProposedAction], Tuple[Candidate, ...]]] = None):
        self.principal = principal
        self.sentinel = sentinel
        self.watchtower = watchtower
        self.executor = executor
        self.consent_store = consent_store
        self.verifier = verifier
        self.generator = generator
        self.ledger: Ledger = watchtower.ledger

    def handle(self, state: SignalState, action: ProposedAction,
               postconditions: Tuple[Tuple[str, object], ...] = (),
               consent_granted: Optional[bool] = None,
               consent_via: str = "plain_text") -> PipelineResult:
        # 1. Evidence: watchtower evaluates the signal. Output = assessment, not permission.
        assessment = self.watchtower.observe(state)

        # 2. Candidate gate: proposals must survive verification before anything else.
        #    A passed gate is itself verification evidence for the Sentinel.
        verification_evidence: Tuple[Evidence, ...] = ()
        if self.generator is not None and self.verifier is not None:
            accepted, rejected = gate(self.generator(state, action), self.verifier, state)
            if rejected:
                self.ledger.append("VERIFICATION", {"stage": "candidate_gate",
                                                    "rejected": [{"text": c.text, "why": why}
                                                                 for c, why in rejected]})
            if not accepted:
                return PipelineResult(False, "candidate gate rejected all proposals", None,
                                      tuple(self.ledger.receipts))
            verification_evidence = (Evidence("candidate_gate", "verification",
                                              f"{len(accepted)} candidate(s) passed post-decode verification"),)

        # 3. Accessible consent — the person decides. Confidence never substitutes.
        consent_id = None
        if action.action_type in CONSENT_REQUIRED:
            request = ConsentRequest(action.action_type, action.scope, state.accessibilities)
            if consent_granted is None:
                self.ledger.append("CONSENT", {"requested": action.action_type,
                                               "scope": action.scope, "outcome": "not_requested_by_user"})
                return PipelineResult(False, "consent required and not requested", None,
                                      tuple(self.ledger.receipts))
            try:
                record = self.consent_store.grant(request, granted=bool(consent_granted), responded_via=consent_via)
            except PermissionError as err:
                # No accessible rendering → consent cannot exist → fail closed.
                self.ledger.append("CONSENT", {"requested": action.action_type, "scope": action.scope,
                                               "outcome": "unrenderable", "detail": str(err)})
                return PipelineResult(False, "consent could not be rendered accessibly — refusing to proceed",
                                      None, tuple(self.ledger.receipts))
            self.ledger.append("CONSENT", {"requested": action.action_type, "scope": action.scope,
                                           "rendered_modalities": list(record.rendered_as),
                                           "granted": record.granted, "via": record.responded_via,
                                           "consent_id": record.consent_id})
            consent_id = record.consent_id if record.granted else None

        # 4. Sentinel decides. There is no confidence parameter here — by signature.
        decision = self.sentinel.decide(AuthorityRequest(
            principal=self.principal, action_type=action.action_type, scope=action.scope,
            urgency=action.urgency, evidence=assessment.findings + verification_evidence,
            consent_id=consent_id))
        self.ledger.append("AUTHORIZATION", {"action": action.action_type, "scope": action.scope,
                                             "granted": decision.granted, "reason": decision.reason,
                                             "capability_id": decision.capability_id})
        if not decision.granted:
            return PipelineResult(False, decision.reason, None, tuple(self.ledger.receipts))

        # 5. Checkpointed execution with postcondition verification.
        result = self.executor.execute(action, decision.capability_id, postconditions)
        return PipelineResult(result.ok, None, result, tuple(self.ledger.receipts))

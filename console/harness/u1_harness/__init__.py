"""u1_harness — reference implementation of the U1 evidence-and-authority control plane.

Design rule (U1 Core): "Intelligence may change. Authority does not."
Model confidence, evaluator scores, and interpretations are EVIDENCE.
Authority is explicit, principal-bound, fail-closed, and receipted.

Layers (u1ai.app's three jobs):
  Harness  — SignalState + consent renderings (accessibility first)
  Evidence — Watchtower monitor/evaluators (U1si-q semantics), PhaseFlow, AnnealMesh gates
  Authority — Sentinel gate + LEDGER receipts + Ignis-style checkpointed execution
"""
__version__ = "0.1.0"

from .state import SignalState, PrivacyTier
from .evaluation import Evidence, Assessment, UrgencyEvaluator, PrivacyGuard, LowConfidenceCaveat
from .authority import Sentinel, AuthorityRequest, AuthorityDecision, Capability
from .consent import ConsentRequest, ConsentStore, RENDERINGS
from .monitor import Watchtower
from .phases import PhaseFlow, Phase
from .candidates import Candidate, Verifier, ConstraintVerifier, rank_candidates
from .execution import SimulatedWorld, CheckpointedExecutor, ExecutionResult
from .ledger import Ledger, Receipt
from .pipeline import U1Pipeline, ProposedAction, PipelineResult

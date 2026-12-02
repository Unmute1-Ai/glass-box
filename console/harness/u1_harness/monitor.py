"""Watchtower — continuous monitor/evaluator over AI-driven and physical-world signals.

Observability is NOT enforcement. Watchtower observes, evaluates, and records;
it has no execute path. Its output is an Assessment (evidence) for the pipeline.
"""
from typing import Iterable, List

from .evaluation import Assessment, Evaluator, Evidence
from .phases import PhaseFlow
from .state import SignalState


class Watchtower:
    def __init__(self, evaluators: Iterable[Evaluator], ledger=None):
        self.evaluators: List[Evaluator] = list(evaluators)
        self.ledger = ledger

    def observe(self, state: SignalState) -> Assessment:
        """Fuse evaluator findings into one assessment; record each as evidence."""
        findings: List[Evidence] = []
        verdict = "no_action"
        conf = 1.0
        for ev in self.evaluators:
            a = ev.evaluate(state)
            findings.extend(a.findings)
            if a.verdict == "flagged":
                verdict = "flagged" if verdict != "action_recommended" else verdict
            elif a.verdict == "action_recommended":
                verdict = "action_recommended"
            conf = min(conf, a.confidence) if a.verdict == "flagged" else conf
        assessment = Assessment(verdict, conf, tuple(findings), evaluator="watchtower")
        if self.ledger is not None:
            for f in findings:
                self.ledger.append("EVIDENCE", {"source": f.source, "kind": f.kind,
                                                "detail": f.detail, "digest": f.digest})
            self.ledger.append("ASSESSMENT", {"verdict": assessment.verdict,
                                              "confidence": assessment.confidence,
                                              "evaluators": [e.name for e in self.evaluators]})
        return assessment

    def watch_phase(self, phase_flow: PhaseFlow, tick: int, proposed: "Phase") -> dict:
        """Passive OT-watch: every transition proposal is evaluated and receipted."""
        outcome = phase_flow.propose(proposed, tick)
        if self.ledger is not None:
            self.ledger.append("STATE", {"tick": tick, "proposed": proposed.value,
                                         "result": outcome.result, "detail": outcome.detail})
        return {"result": outcome.result, "detail": outcome.detail,
                "state": phase_flow.current.value}

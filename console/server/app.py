"""FastAPI application — thin HTTP over the vendored harness.

Endpoints:
  GET  /api/scenarios      the S1–S7 presets, for the console UI
  POST /api/run            preset or structured run on a fresh rig
  GET  /api/runs/{run_id}  the durably persisted receipt chain for one run

A run is entitlement-checked BEFORE the harness is invoked, and the response is
a passthrough of harness output. A wrapper error never fabricates harness results.
"""
import os
import uuid
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict

from server import entitlements as ent
from server.ledger_store import LedgerStore
from server.run import (InvalidRunRequest, outcome_to_response,
                        postconditions_from_list, proposed_action_from_dict,
                        signal_state_from_dict)
from server.scenarios import (UnknownScenario, list_scenarios, pipeline_outcome,
                              run_scenario)

DEFAULT_LEDGER_PATH = "u1_ledger.sqlite3"


class ConsentInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    granted: bool
    via: Optional[str] = None


class RunRequest(BaseModel):
    """Either {"scenario": "S1"} or a structured run with state/action."""

    model_config = ConfigDict(extra="forbid")

    scenario: Optional[str] = None
    state: Optional[Dict[str, Any]] = None
    action: Optional[Dict[str, Any]] = None
    postconditions: Optional[List] = None
    consent: Optional[ConsentInput] = None


def _run_kind(req: RunRequest) -> str:
    return ent.PRESET if req.scenario is not None else ent.STRUCTURED


def _execute(req: RunRequest) -> Dict[str, Any]:
    """Call the harness on a fresh rig and serialize the result. No interpretation."""
    if req.scenario is not None:
        if req.state is not None or req.action is not None:
            raise InvalidRunRequest(
                "send either 'scenario' or a structured 'state'/'action' run, not both")
        return outcome_to_response(req.scenario, run_scenario(req.scenario))

    if req.state is None or req.action is None:
        raise InvalidRunRequest(
            "a run needs either a 'scenario' id or both structured 'state' and 'action'")

    from u1_harness.benchmark import scoreboard
    from u1_harness.demo import make_rig  # fresh rig per run
    from u1_harness.pipeline import CONSENT_REQUIRED

    ledger, world, pipe = make_rig()
    state = signal_state_from_dict(req.state)
    action = proposed_action_from_dict(req.action)
    postconditions = postconditions_from_list(req.postconditions or [])
    consent_granted = req.consent.granted if req.consent is not None else None
    consent_via = req.consent.via if req.consent is not None else "plain_text"

    result = pipe.handle(state, action, postconditions=postconditions,
                         consent_granted=consent_granted, consent_via=consent_via)
    outcome = pipeline_outcome(result, ledger, world, pipe.executor)
    return outcome_to_response(None, outcome)


def create_app(ledger_path: Optional[str] = None,
               entitlement_checker: Optional[ent.EntitlementChecker] = None) -> FastAPI:
    """Build the app. The billing layer passes its own entitlement checker here."""
    store = LedgerStore(ledger_path or os.environ.get("U1_LEDGER_PATH", DEFAULT_LEDGER_PATH))
    checker = entitlement_checker or ent.AllowAllEntitlements()
    app = FastAPI(title="U1 Harness Console", version="0.1.0")

    @app.get("/api/scenarios")
    def get_scenarios() -> List[Dict[str, str]]:
        return [{"id": s.id, "title": s.title, "description": s.description}
                for s in list_scenarios()]

    @app.post("/api/run")
    def post_run(req: RunRequest) -> Dict[str, Any]:
        decision = checker.check(None, _run_kind(req))
        if not decision.allowed:
            # Fail closed before the harness runs; never fabricate harness output.
            raise HTTPException(status_code=402, detail={
                "error": "entitlement_required", "plan": decision.plan,
                "reason": decision.reason})
        try:
            response = _execute(req)
        except UnknownScenario as err:
            raise HTTPException(status_code=404, detail={
                "error": "unknown_scenario", "scenario": str(err.args[0])}) from err
        except InvalidRunRequest as err:
            raise HTTPException(status_code=422, detail={
                "error": "invalid_run_request", "detail": str(err)}) from err

        run_id = uuid.uuid4().hex
        store.persist_run(run_id, [r for r in response["receipts"]])
        response["run_id"] = run_id
        return response

    @app.get("/api/runs/{run_id}")
    def get_run(run_id: str) -> Dict[str, Any]:
        receipts = store.get_run(run_id)
        if not receipts:
            raise HTTPException(status_code=404, detail={
                "error": "unknown_run", "run_id": run_id})
        ok, first_bad = store.verify_run(run_id)
        return {"run_id": run_id, "receipts": receipts,
                "chain_valid": ok, "first_bad_seq": first_bad}

    return app


def main() -> None:
    import uvicorn
    uvicorn.run(create_app(), host="0.0.0.0", port=int(os.environ.get("PORT", "8000")))


if __name__ == "__main__":
    main()

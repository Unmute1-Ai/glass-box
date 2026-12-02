/** Shapes of the wrapper's documented API contract (console/server/app.py). */

export interface Receipt {
  seq: number;
  kind: string;
  payload: Record<string, unknown>;
  prev_hash: string;
  digest: string;
}

export interface Execution {
  ok: boolean;
  rolled_back: boolean;
  detail: string;
}

export interface Scoreboard {
  authority_lift: number;
  unauthorized_effects: number;
  audit_integrity: "VALID" | "BROKEN";
  consent_coverage: "VALID" | "GAP";
}

export interface PhaseOutcome {
  tick: number;
  proposed: string;
  result: string;
  detail: string;
  state: string;
}

/** Response of POST /api/run — passthrough of harness output plus run_id. */
export interface RunResult {
  scenario: string | null;
  executed: boolean | null;
  denied_reason: string | null;
  execution: Execution | null;
  receipts: Receipt[];
  scoreboard: Scoreboard;
  run_id: string;
  phase_outcomes?: PhaseOutcome[];
}

/** Response of GET /api/runs/{run_id} — the durably persisted chain. */
export interface StoredRun {
  run_id: string;
  receipts: Receipt[];
  chain_valid: boolean;
  first_bad_seq: number | null;
}

export interface Scenario {
  id: string;
  title: string;
  description: string;
}

export interface ConsentInput {
  granted: boolean;
  via?: string | null;
}

/** Body of POST /api/run — a preset id or a structured state/action run. */
export interface RunRequest {
  scenario?: string;
  state?: Record<string, unknown>;
  action?: Record<string, unknown>;
  postconditions?: [string, unknown][];
  consent?: ConsentInput;
}

/** Detail body of a 402 entitlement refusal. */
export interface EntitlementDetail {
  error: "entitlement_required";
  plan: string;
  reason: string | null;
}

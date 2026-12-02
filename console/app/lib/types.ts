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

/** GET /api/billing/plans — the tier table, single source of truth on the server. */
export interface BillingTier {
  plan_id: string;
  name: string;
  price_note: string;
  daily_preset_cap: number | null;
  api_access: boolean;
  api_rate_cap_per_hour: number | null;
  structured_runs: boolean;
  webhook_access: boolean;
  run_history: boolean;
}

export interface PlansSurface {
  mode: string;
  tiers: BillingTier[];
}

/** POST /api/billing/checkout — Stripe Checkout session (test mode). */
export interface CheckoutResponse {
  checkout_url: string;
  session_id: string;
  plan: string;
  mode: string;
}

/** POST /api/billing/keys — plaintext appears exactly once. */
export interface IssuedKey {
  key_id: string;
  key: string;
  plan: string;
  mode: string;
}

/** GET /api/billing/keys — one row per key the subject owns. */
export interface ApiKeyRecord {
  key_id: string;
  plan: string;
  status: string;
  created_at: string;
  usage_this_hour: number;
}

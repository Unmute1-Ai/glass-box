/**
 * The one place the console talks to the wrapper. Endpoints and error shapes
 * are the wrapper's documented contract (console/server/app.py). The UI never
 * invents a result: any non-2xx becomes a thrown ApiError the caller renders.
 */
import { parse } from "lossless-json";
import { normalizeRunResult, normalizeScenarios, normalizeStoredRun } from "./normalize";
import type {
  ApiKeyRecord,
  CheckoutResponse,
  EntitlementDetail,
  IssuedKey,
  PlansSurface,
  RunRequest,
  RunResult,
  Scenario,
  StoredRun,
} from "./types";

export class ApiError extends Error {
  readonly status: number;
  constructor(status: number, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.status = status;
  }
}

/** A 402 from the wrapper — the run was refused before the harness executed. */
export class EntitlementDenied extends Error {
  readonly plan: string;
  readonly reason: string | null;
  constructor(detail: EntitlementDetail) {
    super(detail.reason ?? "run requires a higher plan");
    this.plan = detail.plan;
    this.reason = detail.reason;
  }
}

type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

async function parseDetail(response: Response): Promise<unknown> {
  try {
    return parse(await response.text());
  } catch {
    return null;
  }
}

function detailMessage(detail: unknown, fallback: string): string {
  if (detail && typeof detail === "object" && "detail" in detail) {
    const inner = (detail as { detail: unknown }).detail;
    if (typeof inner === "string") return inner;
  }
  return fallback;
}

async function request<T>(path: string, init: RequestInit, fetchImpl: FetchLike): Promise<T> {
  let response: Response;
  try {
    response = await fetchImpl(path, init);
  } catch (cause) {
    throw new ApiError(0, "network error — the console backend is unreachable", { cause });
  }
  if (response.ok) return parse(await response.text()) as T;

  const detail = await parseDetail(response);
  if (response.status === 402 && isEntitlementDetail(detail)) {
    throw new EntitlementDenied((detail as { detail: EntitlementDetail }).detail);
  }
  throw new ApiError(response.status, detailMessage(detail, `request failed (${response.status})`));
}

function isEntitlementDetail(detail: unknown): detail is { detail: EntitlementDetail } {
  const inner = (detail as { detail?: EntitlementDetail } | null)?.detail;
  return (
    typeof inner === "object" &&
    inner !== null &&
    (inner as EntitlementDetail).error === "entitlement_required"
  );
}

export async function fetchScenarios(fetchImpl: FetchLike = fetch): Promise<Scenario[]> {
  return normalizeScenarios(await request<Scenario[]>("/api/scenarios", { method: "GET" }, fetchImpl));
}

export async function postRun(body: RunRequest, fetchImpl: FetchLike = fetch): Promise<RunResult> {
  return normalizeRunResult(await request<RunResult>("/api/run", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  }, fetchImpl));
}

export async function fetchRun(runId: string, fetchImpl: FetchLike = fetch): Promise<StoredRun> {
  return normalizeStoredRun(
    await request<StoredRun>(`/api/runs/${encodeURIComponent(runId)}`, { method: "GET" }, fetchImpl),
  );
}

/** Billing surface — the contract implemented by console/server/billing/ (test mode). */

export async function fetchPlans(fetchImpl: FetchLike = fetch): Promise<PlansSurface> {
  return request<PlansSurface>("/api/billing/plans", { method: "GET" }, fetchImpl);
}

export async function startCheckout(
  plan: string,
  subject: string,
  fetchImpl: FetchLike = fetch,
): Promise<CheckoutResponse> {
  return request<CheckoutResponse>("/api/billing/checkout", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ plan, subject }),
  }, fetchImpl);
}

export async function listKeys(subject: string, fetchImpl: FetchLike = fetch): Promise<ApiKeyRecord[]> {
  const keys = await request<ApiKeyRecord[]>(
    `/api/billing/keys?subject=${encodeURIComponent(subject)}`,
    { method: "GET" },
    fetchImpl,
  );
  return keys.map((k) => ({ ...k, usage_this_hour: Number(k.usage_this_hour) }));
}

export async function issueKey(
  subject: string,
  fetchImpl: FetchLike = fetch,
): Promise<IssuedKey> {
  return request<IssuedKey>("/api/billing/keys", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ subject }),
  }, fetchImpl);
}

export async function revokeKey(
  keyId: string,
  subject: string,
  fetchImpl: FetchLike = fetch,
): Promise<void> {
  await request<{ revoked: boolean; key_id: string; mode: string }>(
    `/api/billing/keys/${encodeURIComponent(keyId)}`,
    { method: "DELETE", headers: { "X-U1-Subject": subject } },
    fetchImpl,
  );
}

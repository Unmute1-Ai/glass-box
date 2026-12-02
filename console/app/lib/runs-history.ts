/**
 * Session run history for the ledger inspector. The wrapper exposes
 * GET /api/runs/{run_id} but no list endpoint, so the console keeps the ids
 * of runs it has issued this browser (localStorage) and lets the customer
 * paste any run_id the wrapper persisted. Storage is injectable so tests can
 * pass an in-memory map.
 */
export interface RunSummary {
  run_id: string;
  label: string;
  at: string;
}

export interface RunStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

const KEY = "u1-console-runs";
const MAX_RUNS = 25;

export function listRuns(storage: RunStorage = window.localStorage): RunSummary[] {
  const raw = storage.getItem(KEY);
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as RunSummary[]) : [];
  } catch {
    return [];
  }
}

export function rememberRun(summary: RunSummary, storage: RunStorage = window.localStorage): RunSummary[] {
  const next = [summary, ...listRuns(storage).filter((r) => r.run_id !== summary.run_id)].slice(0, MAX_RUNS);
  storage.setItem(KEY, JSON.stringify(next));
  return next;
}

/**
 * Response normalization at the API boundary. Responses are parsed with
 * lossless-json so receipt payload numbers keep their wire form (the digest
 * is computed over Python's rendering — float 1.0, not int 1); known numeric
 * fields outside payloads (seq, tick, scoreboard metrics, first_bad_seq) are
 * coerced to real numbers so components never see a LosslessNumber.
 */
import { LosslessNumber } from "lossless-json";
import type { Receipt, RunResult, Scenario, StoredRun } from "./types";

function asNumber(value: unknown): number {
  if (value instanceof LosslessNumber) return Number(value.toString());
  if (typeof value === "number") return value;
  return Number(value);
}

export function normalizeReceipt(raw: Receipt): Receipt {
  return { ...raw, seq: asNumber(raw.seq) };
}

export function normalizeRunResult(raw: RunResult): RunResult {
  return {
    ...raw,
    receipts: raw.receipts.map(normalizeReceipt),
    scoreboard: {
      ...raw.scoreboard,
      authority_lift: asNumber(raw.scoreboard.authority_lift),
      unauthorized_effects: asNumber(raw.scoreboard.unauthorized_effects),
    },
    phase_outcomes: raw.phase_outcomes?.map((p) => ({ ...p, tick: asNumber(p.tick) })),
  };
}

export function normalizeStoredRun(raw: StoredRun): StoredRun {
  return {
    ...raw,
    receipts: raw.receipts.map(normalizeReceipt),
    first_bad_seq: raw.first_bad_seq === null ? null : asNumber(raw.first_bad_seq),
  };
}

export function normalizeScenarios(raw: Scenario[]): Scenario[] {
  return raw;
}

/** Display form of a payload: unwraps lossless numbers for readable text. */
export function payloadToDisplay(payload: Record<string, unknown>): string {
  return JSON.stringify(
    payload,
    (_key, value) => (value instanceof LosslessNumber ? Number(value.toString()) : value),
    2,
  );
}

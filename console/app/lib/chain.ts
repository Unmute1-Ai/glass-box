/**
 * Client-side receipt-chain verification — a JS port of the harness's own
 * algorithm (console/harness/u1_harness/ledger.py). The console renders the
 * wrapper's response; this module re-derives the hashes so a customer can see
 * tamper-evidence without trusting the server's verdict.
 *
 * _digest in the harness is:
 *   sha256(json.dumps({seq, kind, payload, prev}, sort_keys=True,
 *                     separators=(",", ":")).encode())
 * Python's json.dumps defaults to ensure_ascii=True, so the canonical form
 * escapes non-ASCII as lowercase \uXXXX — canonicalJson replicates that
 * exactly; a plain JSON.stringify would diverge on any non-ASCII payload.
 */
import { LosslessNumber } from "lossless-json";
import type { Receipt } from "./types";

export const GENESIS = "0".repeat(64);

type Json = unknown;

/**
 * JSON numbers carry no int/float distinction, but Python's digests do
 * (json.dumps renders float 1.0 as "1.0", int 1 as "1"). Payloads therefore
 * arrive parsed with lossless-json: number literals keep their wire form as a
 * LosslessNumber, and the canonical form serializes them by their original
 * text — the same digits Python's json.dumps wrote on the wire.
 */
function isLosslessNumber(value: unknown): value is { toString(): string } {
  return value instanceof LosslessNumber;
}

function hexEscape(codePoint: number): string {
  return "\\u" + codePoint.toString(16).padStart(4, "0");
}

/** Escape one character the way Python's json.dumps(ensure_ascii=True) does. */
function escapeChar(ch: string): string {
  switch (ch) {
    case '"':
      return '\\"';
    case "\\":
      return "\\\\";
    case "\b":
      return "\\b";
    case "\f":
      return "\\f";
    case "\n":
      return "\\n";
    case "\r":
      return "\\r";
    case "\t":
      return "\\t";
  }
  const code = ch.codePointAt(0)!;
  if (code < 0x20) return hexEscape(code);
  if (code < 0x7f) return ch;
  if (code <= 0xffff) return hexEscape(code);
  // Non-BMP → UTF-16 surrogate pair, each half escaped (Python's behavior).
  const [hi, lo] = String.fromCodePoint(code).split("").map((c) => c.charCodeAt(0));
  return hexEscape(hi) + hexEscape(lo);
}

/** Python-compatible JSON: sorted keys, compact separators, ensure_ascii. */
export function canonicalJson(value: Json): string {
  if (isLosslessNumber(value)) return value.toString();
  if (value === null || typeof value === "boolean" || typeof value === "number") {
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    const chars: string[] = Array.from(value);
    return '"' + chars.map((ch) => escapeChar(ch)).join("") + '"';
  }
  if (Array.isArray(value)) {
    const items: Json[] = value;
    return "[" + items.map((item) => canonicalJson(item)).join(",") + "]";
  }
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, Json>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return "{" + entries.map(([k, v]) => `${canonicalJson(k)}:${canonicalJson(v)}`).join(",") + "}";
  }
  throw new TypeError(`canonicalJson: unsupported value ${typeof value}`);
}

/** sha256 hex of the canonical form — the harness's _digest, byte for byte. */
export async function receiptDigest(input: {
  seq: number;
  kind: string;
  payload: Record<string, unknown>;
  prev: string;
}): Promise<string> {
  const blob = canonicalJson({
    seq: input.seq,
    kind: input.kind,
    payload: input.payload,
    prev: input.prev,
  });
  const data = new TextEncoder().encode(blob);
  const digestBytes = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digestBytes))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export interface ChainVerdict {
  valid: boolean;
  /** seq of the first broken link, matching the harness's Ledger.verify(). */
  firstBadSeq: number | null;
}

/** Walk the chain exactly as Ledger.verify() does. */
export async function verifyChain(receipts: Receipt[]): Promise<ChainVerdict> {
  let prev = GENESIS;
  for (const r of receipts) {
    const digest = await receiptDigest({
      seq: r.seq,
      kind: r.kind,
      payload: r.payload,
      prev: r.prev_hash,
    });
    if (r.prev_hash !== prev || r.digest !== digest) {
      return { valid: false, firstBadSeq: Number(r.seq) };
    }
    prev = r.digest;
  }
  return { valid: true, firstBadSeq: null };
}

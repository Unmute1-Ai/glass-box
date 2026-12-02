/**
 * Chain-verifier tests against golden fixtures generated from the real harness
 * (scripts/_gen_fixtures.py runs S1, S2, S7 through server.scenarios and dumps
 * the wrapper's serialized receipts). The JS verifier must agree with the
 * Python digests byte-for-byte — that is the tamper-evidence property shown to
 * the customer, so its correctness is tested against the harness's own output,
 * not hand-made samples.
 */
import { readFileSync } from "node:fs";
import path from "node:path";
import { parse } from "lossless-json";
import { describe, expect, it } from "vitest";
import { canonicalJson, receiptDigest, verifyChain } from "@/lib/chain";
import type { Receipt } from "@/lib/types";

// Fixtures are parsed with the same lossless parser the API client uses — a
// plain JSON import would collapse Python float 1.0 to 1 and lose the digest
// bytes this suite exists to verify.
const GOLDEN = parse(
  readFileSync(path.resolve(process.cwd(), "test/fixtures/golden.json"), "utf8"),
) as Record<string, Receipt[]>;

describe("canonicalJson", () => {
  it("matches Python json.dumps(sort_keys, compact separators) on a unicode payload", () => {
    const value = { b: 1, a: "héllo →", nested: { z: [1, 2.5], a: true } };
    // Expected produced by python3 -c:
    //   json.dumps(value, sort_keys=True, separators=(",", ":"))
    expect(canonicalJson(value)).toBe(
      '{"a":"h\\u00e9llo \\u2192","b":1,"nested":{"a":true,"z":[1,2.5]}}',
    );
  });

  it("escapes control characters like Python", () => {
    expect(canonicalJson("line\nbreak\t\"q\"\\")).toBe('"line\\nbreak\\t\\"q\\"\\\\"');
  });
});

describe("verifyChain against golden harness output", () => {
  for (const [scenario, receipts] of Object.entries(GOLDEN)) {
    it(`verifies ${scenario} (${receipts.length} receipts) as VALID with recomputed digests`, async () => {
      expect(receipts.length).toBeGreaterThan(0);
      for (const receipt of receipts) {
        await expect(
          receiptDigest({ seq: receipt.seq, kind: receipt.kind, payload: receipt.payload, prev: receipt.prev_hash }),
        ).resolves.toBe(receipt.digest);
      }
      await expect(verifyChain(receipts)).resolves.toEqual({ valid: true, firstBadSeq: null });
    });
  }

  it("flags the first broken seq when a payload is tampered with", async () => {
    const tampered = GOLDEN.S1.map((r) => ({ ...r }));
    tampered[2] = { ...tampered[2], payload: { ...tampered[2].payload, detail: "tampered" } };
    await expect(verifyChain(tampered)).resolves.toEqual({ valid: false, firstBadSeq: 2 });
  });

  it("flags a broken prev_hash link", async () => {
    const tampered = GOLDEN.S1.map((r) => ({ ...r }));
    tampered[3] = { ...tampered[3], prev_hash: "f".repeat(64) };
    await expect(verifyChain(tampered)).resolves.toEqual({ valid: false, firstBadSeq: 3 });
  });

  it("verifies an empty chain as valid (no receipts, no verdict)", async () => {
    await expect(verifyChain([])).resolves.toEqual({ valid: true, firstBadSeq: null });
  });
});

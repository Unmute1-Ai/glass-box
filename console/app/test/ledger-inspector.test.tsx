/**
 * Ledger-inspector tests: per-receipt rendering, client-side chain
 * verification, and agreement with the server's own verdict — including the
 * tampered-chain case where both report the same first broken seq.
 */
import { readFileSync } from "node:fs";
import path from "node:path";
import { parse } from "lossless-json";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { LedgerInspector } from "@/components/LedgerInspector";
import { fetchRun } from "@/lib/api";
import { verifyChain } from "@/lib/chain";
import { normalizeReceipt } from "@/lib/normalize";
import type { Receipt, StoredRun } from "@/lib/types";

vi.mock("@/lib/api", async (importOriginal) => {
  const original = await importOriginal<typeof import("@/lib/api")>();
  return { ...original, fetchRun: vi.fn() };
});

const fetchRunMock = vi.mocked(fetchRun);

function storedRun(receipts: Receipt[], overrides: Partial<StoredRun> = {}): StoredRun {
  return {
    run_id: "run-abc",
    receipts,
    chain_valid: true,
    first_bad_seq: null,
    ...overrides,
  };
}

const S1 = (
  (parse(readFileSync(path.resolve(process.cwd(), "test/fixtures/golden.json"), "utf8")) as {
    S1: Receipt[];
  }).S1
).map(normalizeReceipt);

function tamper(receipts: Receipt[], seq: number): Receipt[] {
  return receipts.map((r) =>
    r.seq === seq ? { ...r, payload: { ...r.payload, detail: "tampered" } } : r,
  );
}

beforeEach(() => {
  fetchRunMock.mockReset();
});

describe("LedgerInspector", () => {
  it("shows the empty state with an explanation when nothing is loaded", async () => {
    render(<LedgerInspector />);
    expect(await screen.findByText("No run loaded")).toBeInTheDocument();
  });

  it("renders every receipt row with seq, kind, payload and hashes", async () => {
    fetchRunMock.mockResolvedValue(storedRun(S1));
    const user = userEvent.setup();
    render(<LedgerInspector />);
    await user.type(screen.getByTestId("run-id-input"), "run-abc");
    await user.click(screen.getByRole("button", { name: "Load run" }));
    const chain = await screen.findByTestId("receipt-chain");
    const rows = within(chain).getAllByRole("listitem");
    expect(rows).toHaveLength(S1.length);
    // Each row carries its own seq and kind (kinds may repeat across receipts).
    S1.forEach((receipt, i) => {
      expect(rows[i]).toHaveTextContent(receipt.kind);
      expect(rows[i]).toHaveAttribute("data-seq", String(receipt.seq));
    });
    // Expandable payload is readable plain text.
    const summary = within(chain).getAllByText("payload")[0];
    await user.click(summary);
    expect(screen.getByText(/urgency=2 below threshold/)).toBeInTheDocument();
  });

  it("client verification returns VALID and agrees with a valid server verdict", async () => {
    fetchRunMock.mockResolvedValue(storedRun(S1));
    const user = userEvent.setup();
    render(<LedgerInspector />);
    await user.type(screen.getByTestId("run-id-input"), "run-abc");
    await user.click(screen.getByRole("button", { name: "Load run" }));
    await user.click(await screen.findByRole("button", { name: "Verify chain" }));
    const verdict = await screen.findByTestId("client-verdict");
    expect(verdict).toHaveTextContent("client verdict: chain VALID");
    expect(verdict).toHaveTextContent("agrees with server");
    expect(screen.getByTestId("server-verdict")).toHaveTextContent("chain_valid=true");
  });

  it("agrees with the server on a tampered chain: same first broken seq", async () => {
    // The server re-walked the chain with the harness's Ledger.verify() and
    // reported the first broken link at seq 2 — the client must say the same.
    const broken = tamper(S1, 2);
    const serverVerdict = await verifyChain(broken);
    expect(serverVerdict).toEqual({ valid: false, firstBadSeq: 2 });
    fetchRunMock.mockResolvedValue(storedRun(broken, { chain_valid: false, first_bad_seq: 2 }));
    const user = userEvent.setup();
    render(<LedgerInspector />);
    await user.type(screen.getByTestId("run-id-input"), "run-abc");
    await user.click(screen.getByRole("button", { name: "Load run" }));
    await user.click(await screen.findByRole("button", { name: "Verify chain" }));
    const verdict = await screen.findByTestId("client-verdict");
    expect(verdict).toHaveTextContent("first broken seq: 2");
    expect(verdict).toHaveTextContent("agrees with server");
  });

  it("displays the disagreement when client and server verdicts diverge", async () => {
    // A lying server (chain_valid=true over a broken chain) must be exposed.
    fetchRunMock.mockResolvedValue(storedRun(tamper(S1, 1), { chain_valid: true, first_bad_seq: null }));
    const user = userEvent.setup();
    render(<LedgerInspector />);
    await user.type(screen.getByTestId("run-id-input"), "run-abc");
    await user.click(screen.getByRole("button", { name: "Load run" }));
    await user.click(await screen.findByRole("button", { name: "Verify chain" }));
    const verdict = await screen.findByTestId("client-verdict");
    expect(verdict).toHaveTextContent("first broken seq: 1");
    expect(verdict).toHaveTextContent("DISAGREES with server");
  });

  it("shows a 404 error naming the run id", async () => {
    fetchRunMock.mockRejectedValue(new (await import("@/lib/api")).ApiError(404, "not found"));
    const user = userEvent.setup();
    render(<LedgerInspector />);
    await user.type(screen.getByTestId("run-id-input"), "missing-id");
    await user.click(screen.getByRole("button", { name: "Load run" }));
    const alert = await screen.findByRole("alert");
    await waitFor(() => expect(alert).toHaveTextContent("run missing-id not found"));
  });
});

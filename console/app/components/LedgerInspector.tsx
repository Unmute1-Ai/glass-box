"use client";

import { useCallback, useEffect, useState } from "react";
import { ApiError, fetchRun } from "@/lib/api";
import { listRuns, rememberRun, type RunSummary } from "@/lib/runs-history";
import { verifyChain, type ChainVerdict } from "@/lib/chain";
import type { StoredRun } from "@/lib/types";
import { EmptyState, ErrorState, LoadingState } from "./States";
import { ReceiptChain } from "./ReceiptChain";

type Fetch =
  | { phase: "idle" }
  | { phase: "loading" }
  | { phase: "error"; message: string }
  | { phase: "loaded"; run: StoredRun };

type Verify =
  | { phase: "unverified" }
  | { phase: "verifying" }
  | { phase: "verdict"; verdict: ChainVerdict };

/**
 * Ledger inspector: one row per receipt for the selected run, plus a
 * client-side chain verification that recomputes every digest and shows VALID
 * or the first broken seq. The verdict is displayed next to the server's own
 * chain_valid so any disagreement between the two is itself visible.
 */
export function LedgerInspector() {
  const [runId, setRunId] = useState("");
  const [fetchState, setFetchState] = useState<Fetch>({ phase: "idle" });
  const [verify, setVerify] = useState<Verify>({ phase: "unverified" });
  const [history, setHistory] = useState<RunSummary[]>([]);

  useEffect(() => {
    // Deferred to a microtask: the browser (localStorage) isn't reachable
    // during SSR render, and the lint rule forbids sync setState in effects.
    void Promise.resolve().then(() => setHistory(listRuns()));
  }, []);

  const load = useCallback((id: string) => {
    setFetchState({ phase: "loading" });
    setVerify({ phase: "unverified" });
    fetchRun(id)
      .then((run) => {
        setFetchState({ phase: "loaded", run });
        setHistory(rememberRun({ run_id: run.run_id, label: `${run.receipts.length} receipts`, at: "" }));
      })
      .catch((err: unknown) => {
        setFetchState({
          phase: "error",
          message:
            err instanceof ApiError
              ? err.status === 404
                ? `run ${id} not found — check the id`
                : err.message
              : "unexpected error fetching the run",
        });
      });
  }, []);

  const runChainVerify = useCallback((run: StoredRun) => {
    setVerify({ phase: "verifying" });
    verifyChain(run.receipts).then((verdict) => setVerify({ phase: "verdict", verdict }));
  }, []);

  return (
    <div className="ledger-inspector" data-testid="ledger-inspector">
      <form
        className="ledger-inspector__load"
        onSubmit={(event) => {
          event.preventDefault();
          if (runId.trim() !== "") load(runId.trim());
        }}
      >
        <label className="field">
          <span className="field__label">run_id</span>
          <input
            data-testid="run-id-input"
            value={runId}
            onChange={(e) => setRunId(e.target.value)}
            placeholder="paste a run id from a run"
          />
        </label>
        <button type="submit" className="button button--primary" disabled={runId.trim() === ""}>
          Load run
        </button>
      </form>

      {history.length > 0 ? (
        <div className="ledger-inspector__history">
          <h3 className="panel-label">RUNS THIS SESSION</h3>
          <ul>
            {history.map((r) => (
              <li key={r.run_id}>
                <button type="button" className="button button--link" onClick={() => load(r.run_id)}>
                  <code>{r.run_id.slice(0, 12)}…</code> {r.label}
                </button>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {fetchState.phase === "loading" ? <LoadingState label="Fetching the persisted receipt chain…" /> : null}
      {fetchState.phase === "error" ? <ErrorState message={fetchState.message} /> : null}

      {fetchState.phase === "loaded" ? (
        <>
          <ChainVerifyBar run={fetchState.run} verify={verify} onVerify={() => runChainVerify(fetchState.run)} />
          <ReceiptChain receipts={fetchState.run.receipts} />
        </>
      ) : null}

      {fetchState.phase === "idle" ? (
        <EmptyState title="No run loaded">
          <p>
            Run a scenario on the run console, then load its run_id here — or paste any run id the
            wrapper persisted. The verify control recomputes the hash chain in this browser and
            shows chain VALID or the first broken sequence; it agrees with the server or the
            disagreement is displayed.
          </p>
        </EmptyState>
      ) : null}
    </div>
  );
}

function ChainVerifyBar({
  run,
  verify,
  onVerify,
}: {
  run: StoredRun;
  verify: Verify;
  onVerify: () => void;
}) {
  return (
    <div className="ledger-inspector__verify" data-testid="chain-verify-bar">
      <button type="button" className="button button--primary" onClick={onVerify} disabled={verify.phase === "verifying"}>
        {verify.phase === "verifying" ? "Verifying…" : "Verify chain"}
      </button>
      {verify.phase === "verdict" ? <VerifyVerdict run={run} verdict={verify.verdict} /> : null}
      <p className="ledger-inspector__server" data-testid="server-verdict">
        server verdict: chain_valid=<strong>{String(run.chain_valid)}</strong>
        {run.first_bad_seq !== null ? `, first_bad_seq=${run.first_bad_seq}` : ""}
      </p>
    </div>
  );
}

function VerifyVerdict({ run, verdict }: { run: StoredRun; verdict: ChainVerdict }) {
  const agrees = verdict.valid === run.chain_valid;
  return (
    <p
      className={"ledger-inspector__verdict" + (verdict.valid ? "" : " ledger-inspector__verdict--broken")}
      data-testid="client-verdict"
      role="status"
    >
      client verdict: {verdict.valid ? "chain VALID" : `first broken seq: ${verdict.firstBadSeq}`}
      {agrees ? (
        <span> · agrees with server</span>
      ) : (
        <span role="alert">
          {" "}
          · DISAGREES with server (server says chain_valid={String(run.chain_valid)}) — treat the run
          as tampered
        </span>
      )}
    </p>
  );
}

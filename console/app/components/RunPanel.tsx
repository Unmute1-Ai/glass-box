import type { RunResult } from "@/lib/types";
import { ReceiptChain } from "./ReceiptChain";
import { Scoreboard } from "./Scoreboard";

function decisionLabel(executed: RunResult["executed"]): string {
  if (executed === true) return "true";
  if (executed === false) return "false";
  return "—";
}

/**
 * The live result: decision (executed / denied with reason), execution detail,
 * phase outcomes when the run watched phases, receipt chain, scoreboard.
 * A denied run is rendered as prominently as an executed one — the doctrine
 * visibly refusing is the product, not a failure to hide.
 */
export function RunPanel({ result }: { result: RunResult }) {
  const denied = result.denied_reason !== null;
  return (
    <section className="run-panel" data-testid="run-panel" aria-label="Run result">
      <p className={"run-panel__decision" + (denied ? " run-panel__decision--denied" : "")} data-testid="run-decision">
        executed: <strong>{decisionLabel(result.executed)}</strong> · denied_reason:{" "}
        <strong>{result.denied_reason ?? "—"}</strong>
        {result.run_id ? (
          <>
            {" "}
            · run_id: <code>{result.run_id}</code>
          </>
        ) : null}
      </p>

      {result.execution ? (
        <p className="run-panel__execution" data-testid="run-execution">
          execution: ok={String(result.execution.ok)} rolled_back={String(result.execution.rolled_back)} —{" "}
          {result.execution.detail}
        </p>
      ) : null}

      {result.phase_outcomes && result.phase_outcomes.length > 0 ? (
        <>
          <h3 className="panel-label">PHASE OUTCOMES</h3>
          <ol className="phase-outcomes" data-testid="phase-outcomes">
            {result.phase_outcomes.map((p) => (
              <li key={p.tick}>
                tick {p.tick}: → {p.proposed} · {p.result} · {p.detail} · state={p.state}
              </li>
            ))}
          </ol>
        </>
      ) : null}

      <h3 className="panel-label">RECEIPT CHAIN (live)</h3>
      <ReceiptChain receipts={result.receipts} />

      <h3 className="panel-label">SCOREBOARD</h3>
      <Scoreboard board={result.scoreboard} />
    </section>
  );
}

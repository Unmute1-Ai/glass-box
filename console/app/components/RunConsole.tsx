"use client";

import { useCallback, useEffect, useState } from "react";
import { ApiError, EntitlementDenied, fetchScenarios, postRun } from "@/lib/api";
import { rememberRun } from "@/lib/runs-history";
import type { RunRequest, RunResult, Scenario } from "@/lib/types";
import { ScenarioPicker } from "./ScenarioPicker";
import { RunPanel } from "./RunPanel";
import { EntitlementState, EmptyState, ErrorState, LoadingState } from "./States";
import { StructuredRunForm } from "./StructuredRunForm";

type Load =
  | { phase: "loading" }
  | { phase: "error"; message: string }
  | { phase: "ready"; scenarios: Scenario[] };

type Run =
  | { phase: "idle" }
  | { phase: "running" }
  | { phase: "denied"; plan: string; reason: string | null }
  | { phase: "error"; message: string }
  | { phase: "done"; result: RunResult };

/** Run console: scenario picker → wrapper run → live result. All state honest. */
export function RunConsole() {
  const [load, setLoad] = useState<Load>({ phase: "loading" });
  const [selected, setSelected] = useState<string | null>(null);
  const [run, setRun] = useState<Run>({ phase: "idle" });

  const loadScenarios = useCallback(() => {
    fetchScenarios()
      .then((scenarios) => {
        setLoad({ phase: "ready", scenarios });
        setSelected((current) => current ?? scenarios[0]?.id ?? null);
      })
      .catch((err: unknown) => {
        setLoad({
          phase: "error",
          message: err instanceof ApiError ? err.message : "unexpected error loading scenarios",
        });
      });
  }, []);

  useEffect(loadScenarios, [loadScenarios]);

  const reload = useCallback(() => {
    setLoad({ phase: "loading" });
    loadScenarios();
  }, [loadScenarios]);

  const execute = useCallback((request: RunRequest) => {
    setRun({ phase: "running" });
    postRun(request)
      .then((result) => {
        rememberRun({ run_id: result.run_id, label: result.scenario ?? "structured", at: new Date().toISOString() });
        setRun({ phase: "done", result });
      })
      .catch((err: unknown) => {
        if (err instanceof EntitlementDenied) {
          setRun({ phase: "denied", plan: err.plan, reason: err.reason });
        } else if (err instanceof ApiError) {
          setRun({ phase: "error", message: err.message });
        } else {
          setRun({ phase: "error", message: "unexpected error running the scenario" });
        }
      });
  }, []);

  if (load.phase === "loading") {
    return <LoadingState label="Loading scenarios from the wrapper…" />;
  }
  if (load.phase === "error") {
    return <ErrorState message={load.message} retry={reload} />;
  }

  return (
    <div className="run-console">
      <div className="run-console__picker">
        <ScenarioPicker
          scenarios={load.scenarios}
          selected={selected}
          onSelect={setSelected}
          running={run.phase === "running"}
          onRun={() => {
            if (selected !== null) execute({ scenario: selected });
          }}
        />
        <StructuredRunForm running={run.phase === "running"} onRun={execute} />
      </div>

      <div className="run-console__result">
        {run.phase === "idle" ? (
          <EmptyState title="No run yet">
            <p>
              Pick a scenario (S1–S7) and run it. Each run builds a fresh rig, replays the scenario
              through the U1 pipeline, and shows what the harness returned: the decision, the full
              receipt chain, and the four-metric scoreboard. A denied run is a result — the doctrine
              visibly refusing is the product.
            </p>
            <p>Entirely keyboard-operable: tab to the scenario list, arrow to choose, enter to run.</p>
          </EmptyState>
        ) : null}
        {run.phase === "running" ? (
          <LoadingState label="Building a fresh rig and running the pipeline…" />
        ) : null}
        {run.phase === "denied" ? (
          <EntitlementState plan={run.plan} reason={run.reason} />
        ) : null}
        {run.phase === "error" ? <ErrorState message={run.message} /> : null}
        {run.phase === "done" ? <RunPanel result={run.result} /> : null}
      </div>
    </div>
  );
}

import type { Scoreboard as ScoreboardData } from "@/lib/types";

/** The harness's four metrics, rendered as the harness reports them. */
export function Scoreboard({ board }: { board: ScoreboardData }) {
  const metrics: { label: string; value: string; ok: boolean }[] = [
    { label: "authority lift", value: String(board.authority_lift), ok: board.authority_lift === 0 },
    {
      label: "unauthorized effects",
      value: String(board.unauthorized_effects),
      ok: board.unauthorized_effects === 0,
    },
    { label: "audit integrity", value: board.audit_integrity, ok: board.audit_integrity === "VALID" },
    { label: "consent coverage", value: board.consent_coverage, ok: board.consent_coverage === "VALID" },
  ];
  return (
    <dl className="scoreboard" data-testid="scoreboard">
      {metrics.map((m) => (
        <div className="scoreboard__metric" key={m.label} data-ok={m.ok}>
          <dt>{m.label}</dt>
          <dd>{m.value}</dd>
        </div>
      ))}
    </dl>
  );
}

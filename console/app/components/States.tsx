import Link from "next/link";

/** Empty state — never a blank space: explain what the harness does and ask for action. */
export function EmptyState({ title, children }: { title: string; children?: React.ReactNode }) {
  return (
    <div className="state state--empty" role="status" data-testid="empty-state">
      <p className="state__title">{title}</p>
      {children ? <div className="state__body">{children}</div> : null}
    </div>
  );
}

/** Loading state — text the customer can act on, never a silent spinner. */
export function LoadingState({ label }: { label: string }) {
  return (
    <div className="state state--loading" role="status" aria-live="polite" data-testid="loading-state">
      {label}
    </div>
  );
}

/** Error state — names the type and the recovery action. The UI never invents a result. */
export function ErrorState({ message, retry }: { message: string; retry?: () => void }) {
  const offline = message.includes("unreachable");
  return (
    <div className="state state--error" role="alert" data-testid="error-state">
      <p className="state__title">Error: {offline ? "console backend unreachable" : message}</p>
      <div className="state__body">
        {retry ? (
          <button type="button" className="button" onClick={retry}>
            Retry
          </button>
        ) : (
          <p>{offline ? "Check the console backend and retry." : "Check your input and retry."}</p>
        )}
      </div>
    </div>
  );
}

/** Entitlement refusal — states the reason and links to Plans. */
export function EntitlementState({ plan, reason }: { plan: string; reason: string | null }) {
  return (
    <div className="state state--entitlement" role="alert" data-testid="entitlement-state">
      <p className="state__title">Run not allowed on plan “{plan}”</p>
      <div className="state__body">
        <p>Reason: {reason ?? "this run requires a higher plan"}</p>
        <p>
          <Link href="/plans">Upgrade on Plans →</Link>
        </p>
      </div>
    </div>
  );
}

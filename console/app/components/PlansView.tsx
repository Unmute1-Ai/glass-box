"use client";

import { useCallback, useEffect, useState } from "react";
import {
  ApiError,
  fetchPlans,
  issueKey,
  listKeys,
  revokeKey,
  startCheckout,
} from "@/lib/api";
import { ensureSubject } from "@/lib/subject";
import type { ApiKeyRecord, BillingTier } from "@/lib/types";

/**
 * Plans: tier comparison, Stripe test-mode checkout, and API-key management.
 *
 * Billing contract (implemented by console/server/billing/, served by the
 * wrapper — every surface is labeled test mode):
 *   GET    /api/billing/plans                → { mode, tiers[] }
 *   POST   /api/billing/checkout             → { checkout_url } (Stripe session)
 *   GET    /api/billing/keys?subject=…       → ApiKeyRecord[]
 *   POST   /api/billing/keys                 → { key_id, key (plaintext once), plan }
 *   DELETE /api/billing/keys/{key_id}        → { revoked: true }
 *
 * A 402 from key issuance means no active paid subscription (fail closed):
 * the notice names the reason and the tier table above is the upgrade path.
 */

type Checkout =
  | { phase: "idle" }
  | { phase: "starting"; plan: string }
  | { phase: "notice"; message: string };

type Keys =
  | { phase: "ready"; keys: ApiKeyRecord[] }
  | { phase: "error"; message: string };

export function PlansView() {
  const [tiers, setTiers] = useState<BillingTier[] | null>(null);
  const [plansError, setPlansError] = useState<string | null>(null);
  const [checkout, setCheckout] = useState<Checkout>({ phase: "idle" });
  const [keys, setKeys] = useState<Keys>({ phase: "ready", keys: [] });
  const [issuedKey, setIssuedKey] = useState<string | null>(null);

  const loadPlans = useCallback(() => {
    fetchPlans()
      .then((surface) => {
        setTiers(surface.tiers);
        setPlansError(null);
      })
      .catch((err: unknown) => {
        setTiers(null);
        setPlansError(
          err instanceof ApiError ? err.message : "unexpected error loading plans",
        );
      });
  }, []);

  const refreshKeys = useCallback(() => {
    listKeys(ensureSubject())
      .then((rows) => setKeys({ phase: "ready", keys: rows }))
      .catch((err: unknown) => {
        setKeys({
          phase: "error",
          message: err instanceof ApiError ? err.message : "unexpected error loading API keys",
        });
      });
  }, []);

  function startCheckoutFor(plan: BillingTier) {
    setCheckout({ phase: "starting", plan: plan.plan_id });
    startCheckout(plan.plan_id, ensureSubject())
      .then((session) => {
        window.location.assign(session.checkout_url);
      })
      .catch((err: unknown) => {
        const message =
          err instanceof ApiError ? err.message : "unexpected error starting checkout";
        setCheckout({ phase: "notice", message: `${plan.name}: ${message}` });
      });
  }

  function issue() {
    issueKey(ensureSubject())
      .then((issued) => {
        setIssuedKey(issued.key);
        refreshKeys();
      })
      .catch((err: unknown) => {
        setKeys({
          phase: "error",
          message:
            err instanceof ApiError
              ? `${err.message}${err.status === 402 ? " — requires an active paid plan (upgrade above)." : ""}`
              : "unexpected error issuing key",
        });
      });
  }

  function revoke(id: string) {
    revokeKey(id, ensureSubject())
      .then(() => refreshKeys())
      .catch((err: unknown) => {
        setKeys({
          phase: "error",
          message: err instanceof ApiError ? err.message : "unexpected error revoking key",
        });
      });
  }

  useEffect(() => {
    // Loaders set state only in promise continuations — no sync setState here.
    loadPlans();
    refreshKeys();
  }, [loadPlans, refreshKeys]);

  function tierCell(value: boolean | null, capped: boolean): string {
    if (value === false) return "—";
    if (capped) return "✓ (metered)";
    return "✓";
  }

  return (
    <div className="plans" data-testid="plans-view">
      {plansError !== null ? (
        <div className="state state--error" role="alert">
          <p>Error loading plans: {plansError}</p>
          <button type="button" className="button" onClick={loadPlans}>
            Retry
          </button>
        </div>
      ) : null}

      {tiers === null && plansError === null ? (
        <LoadingState label="Loading plans…" />
      ) : null}

      {tiers !== null ? (
        <table className="plans__table" data-testid="plans-table">
          <caption className="visually-hidden">Plan tiers and what each includes</caption>
          <thead>
            <tr>
              <th scope="col">Tier</th>
              <th scope="col">Price (test mode)</th>
              <th scope="col">Console runs</th>
              <th scope="col">API</th>
              <th scope="col">Structured runs</th>
              <th scope="col"></th>
            </tr>
          </thead>
          <tbody>
            {tiers.map((tier) => (
              <tr key={tier.plan_id}>
                <th scope="row">{tier.name}</th>
                <td>{tier.price_note}</td>
                <td>
                  {tier.daily_preset_cap === null
                    ? "Unlimited preset runs"
                    : `${tier.daily_preset_cap} preset runs/day`}{" "}
                  {tier.run_history ? "· run history" : ""}
                </td>
                <td>{tierCell(tier.api_access, tier.api_rate_cap_per_hour !== null)}</td>
                <td>{tier.structured_runs ? "✓" : "—"}</td>
                <td>
                  {tier.price_note !== "$0" ? (
                    <button
                      type="button"
                      className="button button--primary"
                      onClick={() => startCheckoutFor(tier)}
                      disabled={checkout.phase === "starting"}
                    >
                      {checkout.phase === "starting" && checkout.plan === tier.plan_id
                        ? "Starting checkout…"
                        : `Upgrade to ${tier.plan_id}`}
                    </button>
                  ) : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}

      {checkout.phase === "notice" ? (
        <p role="status" className="plans__notice" data-testid="checkout-notice">
          {checkout.message} All prices are Stripe <strong>test mode</strong> — no real payment is
          processed.
        </p>
      ) : null}

      <section className="plans__keys" aria-label="API keys">
        <h3 className="panel-label">API KEYS (PAID TIERS)</h3>
        {keys.phase === "error" ? <ErrorLine message={keys.message} /> : null}
        {keys.phase === "ready" ? (
          <>
            {keys.keys.length === 0 ? (
              <p data-testid="keys-empty">
                No API keys issued yet. Keys become available with an active Operator or Enterprise
                plan.
              </p>
            ) : (
              <ul data-testid="key-list">
                {keys.keys.map((k) => (
                  <li key={k.key_id}>
                    <code>{k.key_id}</code> · {k.plan} · {k.status} · {k.usage_this_hour} calls this
                    hour{" "}
                    <button
                      type="button"
                      className="button button--danger"
                      onClick={() => revoke(k.key_id)}
                    >
                      Revoke
                    </button>
                  </li>
                ))}
              </ul>
            )}
            <button type="button" className="button" onClick={issue}>
              Issue API key
            </button>
            {issuedKey ? (
              <p className="plans__issued" role="status" data-testid="issued-key">
                New key (shown once): <code>{issuedKey}</code> — store it now; a revoked key fails
                closed.
              </p>
            ) : null}
          </>
        ) : null}
      </section>

      <p className="plans__denial-note">
        If a run was refused with an entitlement reason, the reason named the missing plan — upgrade
        here. A failed payment blocks access; it never changes what a run returns.
      </p>
    </div>
  );
}

function LoadingState({ label }: { label: string }) {
  return (
    <p role="status" className="state state--loading" data-testid="plans-loading">
      {label}
    </p>
  );
}

function ErrorLine({ message }: { message: string }) {
  return (
    <p role="alert" className="state state--error">
      Error: {message}
    </p>
  );
}

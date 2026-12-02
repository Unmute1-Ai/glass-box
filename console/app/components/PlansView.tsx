"use client";

import { useCallback, useEffect, useState } from "react";
import { ApiError } from "@/lib/api";

/**
 * Plans: tier comparison, Stripe test-mode checkout, and API-key management.
 *
 * Billing contract (owned by the billing layer, console/server/billing/):
 *   POST /api/checkout { plan }            → { url }  Stripe Checkout session
 *   GET  /api/keys                          → { keys: ApiKeyRecord[] }
 *   POST /api/keys                          → { key, id }
 *   DELETE /api/keys/{id}                   → 204
 * These endpoints may not exist until the billing layer lands; every call
 * degrades to an honest "billing service not connected" state, never a fake.
 */

interface Tier {
  id: string;
  name: string;
  price: string;
  runs: string;
  api: string;
}

const TIERS: Tier[] = [
  { id: "observer", name: "Observer (free)", price: "$0", runs: "Scenario presets S1–S7, limited runs/day", api: "None" },
  { id: "operator", name: "Operator", price: "$29/mo", runs: "Unlimited preset runs, run history", api: "Metered key, low rate cap" },
  { id: "enterprise", name: "Enterprise", price: "$499/mo", runs: "Unlimited + structured custom runs", api: "Metered key, high cap, webhook access" },
];

interface ApiKeyRecord {
  id: string;
  created_at: string;
  last_used?: string | null;
}

type Checkout =
  | { phase: "idle" }
  | { phase: "starting"; plan: string }
  | { phase: "unavailable"; message: string }
  | { phase: "error"; message: string };

type Keys =
  | { phase: "unavailable"; message: string }
  | { phase: "ready"; keys: ApiKeyRecord[] }
  | { phase: "error"; message: string };

const CURRENT_PLAN = "observer";

export function PlansView() {
  const [checkout, setCheckout] = useState<Checkout>({ phase: "idle" });
  const [keys, setKeys] = useState<Keys>({ phase: "ready", keys: [] });
  const [issuedKey, setIssuedKey] = useState<string | null>(null);

  const refreshKeys = useCallback(() => {
    fetch("/api/keys")
      .then(async (res) => {
        if (res.status === 404 || res.status === 501) {
          setKeys({ phase: "unavailable", message: "API-key service not connected yet — billing layer pending." });
          return;
        }
        if (!res.ok) throw new ApiError(res.status, `key list failed (${res.status})`);
        const body = (await res.json()) as { keys?: ApiKeyRecord[] };
        setKeys({ phase: "ready", keys: body.keys ?? [] });
      })
      .catch((err: unknown) => {
        setKeys({
          phase: "error",
          message: err instanceof ApiError ? err.message : "unexpected error loading API keys",
        });
      });
  }, []);

  useEffect(refreshKeys, [refreshKeys]);

  function startCheckout(plan: string) {
    setCheckout({ phase: "starting", plan });
    fetch("/api/checkout", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ plan }),
    })
      .then(async (res) => {
        if (res.status === 404 || res.status === 501) {
          setCheckout({
            phase: "unavailable",
            message: `Checkout for ${plan} not connected yet — billing layer pending (test mode).`,
          });
          return;
        }
        if (!res.ok) throw new ApiError(res.status, `checkout failed (${res.status})`);
        const body = (await res.json()) as { url?: string };
        if (typeof body.url === "string") {
          window.location.assign(body.url);
          return;
        }
        throw new ApiError(res.status, "checkout response had no session url");
      })
      .catch((err: unknown) => {
        setCheckout({
          phase: "error",
          message: err instanceof ApiError ? err.message : "unexpected error starting checkout",
        });
      });
  }

  async function issueKey() {
    try {
      const res = await fetch("/api/keys", { method: "POST" });
      if (res.status === 404 || res.status === 501) {
        setKeys({ phase: "unavailable", message: "API-key service not connected yet — billing layer pending." });
        return;
      }
      if (!res.ok) throw new ApiError(res.status, `key issue failed (${res.status})`);
      const body = (await res.json()) as { key?: string };
      if (typeof body.key === "string") setIssuedKey(body.key);
      refreshKeys();
    } catch (err) {
      setKeys({
        phase: "error",
        message: err instanceof ApiError ? err.message : "unexpected error issuing key",
      });
    }
  }

  async function revokeKey(id: string) {
    try {
      const res = await fetch(`/api/keys/${encodeURIComponent(id)}`, { method: "DELETE" });
      if (res.status === 404 || res.status === 501) {
        setKeys({ phase: "unavailable", message: "API-key service not connected yet — billing layer pending." });
        return;
      }
      if (!res.ok) throw new ApiError(res.status, `revoke failed (${res.status})`);
      refreshKeys();
    } catch (err) {
      setKeys({
        phase: "error",
        message: err instanceof ApiError ? err.message : "unexpected error revoking key",
      });
    }
  }

  return (
    <div className="plans" data-testid="plans-view">
      <table className="plans__table" data-testid="plans-table">
        <caption className="visually-hidden">Plan tiers and what each includes</caption>
        <thead>
          <tr>
            <th scope="col">Tier</th>
            <th scope="col">Price (test mode)</th>
            <th scope="col">Console runs</th>
            <th scope="col">API</th>
            <th scope="col"></th>
          </tr>
        </thead>
        <tbody>
          {TIERS.map((tier) => (
            <tr key={tier.id} data-current={tier.id === CURRENT_PLAN}>
              <th scope="row">
                {tier.name}
                {tier.id === CURRENT_PLAN ? (
                  <span className="plans__current-badge"> · current plan</span>
                ) : null}
              </th>
              <td>{tier.price}</td>
              <td>{tier.runs}</td>
              <td>{tier.api}</td>
              <td>
                {tier.id !== CURRENT_PLAN ? (
                  <button
                    type="button"
                    className="button button--primary"
                    onClick={() => startCheckout(tier.id)}
                    disabled={checkout.phase === "starting"}
                  >
                    {checkout.phase === "starting" && checkout.plan === tier.id
                      ? "Starting checkout…"
                      : `Upgrade to ${tier.id}`}
                  </button>
                ) : null}
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      {checkout.phase === "unavailable" || checkout.phase === "error" ? (
        <p role="status" className="plans__notice" data-testid="checkout-notice">
          {checkout.message} All prices are Stripe <strong>test mode</strong> — no real payment is processed.
        </p>
      ) : null}

      <section className="plans__keys" aria-label="API keys">
        <h3 className="panel-label">API KEYS (PAID TIERS)</h3>
        {keys.phase === "unavailable" ? <p role="status">{keys.message}</p> : null}
        {keys.phase === "error" ? <ErrorLine message={keys.message} /> : null}
        {keys.phase === "ready" ? (
          <>
            {keys.keys.length === 0 ? (
              <p>No API keys issued. Keys become available on Operator and Enterprise plans.</p>
            ) : (
              <ul data-testid="key-list">
                {keys.keys.map((k) => (
                  <li key={k.id}>
                    <code>{k.id}</code> · created {k.created_at} · last used {k.last_used ?? "never"}{" "}
                    <button type="button" className="button button--danger" onClick={() => revokeKey(k.id)}>
                      Revoke
                    </button>
                  </li>
                ))}
              </ul>
            )}
            <button type="button" className="button" onClick={issueKey}>
              Issue API key
            </button>
            {issuedKey ? (
              <p className="plans__issued" role="status" data-testid="issued-key">
                New key (shown once): <code>{issuedKey}</code> — store it now; a revoked key fails closed.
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

function ErrorLine({ message }: { message: string }) {
  return (
    <p role="alert" className="state state--error">
      Error: {message}
    </p>
  );
}

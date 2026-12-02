# U1 Harness Console

A hosted console that runs the verified U1 Control-Plane Harness scenarios
(S1–S7) behind Stripe **test-mode** paid access. The vendored harness
(`harness/u1_harness/`, frozen by `SHA256SUMS`) is imported, never modified:
the serving wrapper owns HTTP, persistence, entitlements, and billing, and
every run response is a verbatim passthrough of harness output.

## Layout

```
console/
├── harness/          vendored harness + SHA256SUMS + 20/32-test suites
├── server/           thin FastAPI wrapper (this package)
│   ├── app.py        POST /api/run — entitlement hook gates before the harness
│   ├── billing/      Stripe test-mode billing (tiers, checkout, webhooks, keys)
│   └── tests/        wrapper + billing unit tests
└── app/              console UI (separate work stream)
```

## Running

```bash
pip install -r server/requirements.txt
# wrapper only (no billing):
cd server && uvicorn app:create_app --factory --port 8000
# with billing (requires the env vars below):
cd server && python -c \
  "from server.billing import create_billing_app; import uvicorn; \
   uvicorn.run(create_billing_app(), host='0.0.0.0', port=8000)"
```

Tests (from `console/server`): `python -m pytest tests/ -q`.
Harness suites (from `console/harness`): `python -m unittest discover -s tests`
and `python -m unittest discover -s redteam`.

## Required environment variables

The billing layer **fails closed at startup** if these are missing. No key is
ever committed, logged, or echoed — set them in the deployment environment
(and in GitHub Actions secrets if a workflow needs them):

| Variable | Purpose |
|---|---|
| `STRIPE_SECRET_KEY` | Stripe **test-mode** secret key (`sk_test_…`) — required |
| `STRIPE_WEBHOOK_SECRET` | Stripe test-mode webhook signing secret (`whsec_…`) — required |
| `STRIPE_PRICE_OPERATOR` | Stripe price ID for the Operator tier ($29/mo test price) — required for checkout |
| `STRIPE_PRICE_ENTERPRISE` | Stripe price ID for the Enterprise tier ($499/mo test price) — required for checkout |

Optional: `U1_LEDGER_PATH` (receipt ledger, default `u1_ledger.sqlite3`),
`U1_BILLING_PATH` (billing store, default `u1_billing.sqlite3`),
`U1_BASE_URL` (checkout success/cancel URL base), `PORT`.

## Tiers (test mode)

| Tier | Price (test) | Console runs | API |
|---|---|---|---|
| Observer | $0 | Presets S1–S7, capped daily (5/day) | None |
| Operator | $29/mo | Unlimited presets, run history | Metered key, 60 req/hour |
| Enterprise | $499/mo | + structured custom runs | Metered key, 600 req/hour, webhook access |

Prices are Stripe config, not code — changing them never changes this repo.

## Billing surface (all labeled test mode)

- `GET  /api/billing/plans` — tier table with limits, `mode: "test mode"`
- `POST /api/billing/checkout` — Stripe Checkout session for a paid plan
  (`{"plan": "operator", "subject": "email"}`)
- `POST /api/billing/webhook` — signature-verified Stripe events; the only
  writer of the entitlement cache (`checkout.session.completed`,
  `customer.subscription.updated|deleted`, `invoice.payment_failed`)
- `POST /api/billing/keys` — issue an API key (active paid plan required;
  plaintext shown once, stored SHA-256-hashed)
- `GET/DELETE /api/billing/keys[/{id}]` — list usage / revoke
- `POST /api/v1/run` — metered API runs (`X-API-Key` header); presets for
  Operator+, structured runs for Enterprise; capped keys get 429, unknown or
  **revoked keys fail closed with 401**

## Fail-closed properties

- Entitlement is checked **before** the harness runs; a denial never fabricates
  harness output.
- Payment failure (`invoice.payment_failed`, past-due/canceled subscriptions)
  blocks access entirely — it never downgrades run behavior.
- Free-tier visitors who hit the daily cap are refused with an upgrade link
  (`/api/billing/checkout?plan=…`).
- Missing billing env vars abort app startup; billing never half-runs.

## Test mode

Every billing surface is labeled test mode until live keys are issued — a
deliberate, separate act. Stripe test cards (`4242 4242 4242 4242`) exercise
checkout; the webhook signing secret comes from the Stripe dashboard's
test-mode webhook endpoint configuration.

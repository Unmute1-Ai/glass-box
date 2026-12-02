"""Stripe test-mode billing for the U1 console.

Layers (all inside this package per the OD-3 work order):
  plans.py         tier definitions and limits — single source of truth
  store.py         entitlement cache, API keys, metering, daily caps (SQLite)
  checkout.py      Stripe Checkout session creation
  webhooks.py      webhook signature verification + entitlement-cache writes
  api_keys.py      key issuance, authentication, metering
  entitlements.py  the checker installed at the wrapper's entitlement hook
  integrate.py     create_billing_app() — routes, identity middleware, wiring
"""
from server.billing.integrate import create_billing_app  # noqa: F401

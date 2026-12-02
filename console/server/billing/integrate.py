"""Billing integration — wires Stripe billing onto the wrapper's entitlement hook.

create_billing_app() is the billing-mode entrypoint: it builds the standard
wrapper app with StripeEntitlementChecker installed at the hook's constructor
seam (server.app.create_app(entitlement_checker=...)), adds caller-identity
middleware so console runs can be attributed without touching the wrapper, and
mounts the billing routes (checkout, webhook, keys, metered API).

Required environment (fail closed at startup, documented in console/README.md):
  STRIPE_SECRET_KEY       Stripe test-mode secret key
  STRIPE_WEBHOOK_SECRET   Stripe test-mode webhook signing secret
No key material is ever committed or logged.
"""
import os
import uuid
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, ConfigDict

from server import entitlements as ent
from server.app import RunRequest, _execute
from server.billing import api_keys, checkout, webhooks
from server.billing.entitlements import (StripeEntitlementChecker,
                                         current_subject, plan_surface)
from server.billing.plans import (BillingError, PAID_PLAN_IDS, PLANS,
                                  TEST_MODE_LABEL)
from server.billing.store import BillingStore

REQUIRED_ENV_VARS = ("STRIPE_SECRET_KEY", "STRIPE_WEBHOOK_SECRET")
DEFAULT_BASE_URL = "http://localhost:8000"


class CheckoutRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    plan: str
    subject: str


class KeyIssueRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    subject: Optional[str] = None


def require_billing_env() -> Dict[str, str]:
    missing = [name for name in REQUIRED_ENV_VARS if not os.environ.get(name)]
    if missing:
        # Fail closed: billing never half-runs without its credentials.
        raise RuntimeError(
            f"missing required billing environment variables: {', '.join(missing)} "
            f"(see console/README.md)")
    return {name: os.environ[name] for name in REQUIRED_ENV_VARS}


def _identity(request: Request) -> tuple:
    """Caller identity for console gating: explicit header, cookie, or minted id."""
    header_subject = request.headers.get("X-U1-Subject")
    if header_subject:
        return header_subject, False
    cookie_subject = request.cookies.get("u1_subject")
    if cookie_subject:
        return cookie_subject, False
    return f"anon-{uuid.uuid4().hex}", True


def create_billing_app(ledger_path: Optional[str] = None,
                       billing_store: Optional[BillingStore] = None,
                       base_url: Optional[str] = None,
                       stripe_module: Optional[Any] = None,
                       **wrapper_kwargs) -> FastAPI:
    """The billing-enabled console app: wrapper + Stripe entitlement hook + routes."""
    require_billing_env()
    store = billing_store or BillingStore(
        os.environ.get("U1_BILLING_PATH", "u1_billing.sqlite3"))
    checker = StripeEntitlementChecker(store)
    from server.app import create_app
    wrapper_app = create_app(ledger_path=ledger_path,
                             entitlement_checker=checker, **wrapper_kwargs)

    # Resolve (and issue, for first-time visitors) caller identity before the
    # entitlement hook reads it, and set the cookie that makes it sticky.
    @wrapper_app.middleware("http")
    async def identify_caller(request: Request, call_next):
        subject, is_new = _identity(request)
        current_subject.set(subject)
        response = await call_next(request)
        if is_new:
            response.set_cookie("u1_subject", subject, httponly=True, samesite="lax")
        return response

    @wrapper_app.get("/api/billing/plans")
    def get_plans() -> Dict[str, Any]:
        return plan_surface()

    @wrapper_app.post("/api/billing/checkout")
    def post_checkout(body: CheckoutRequest) -> Dict[str, Any]:
        try:
            return checkout.create_checkout_session(
                body.plan, body.subject, base_url or os.environ.get("U1_BASE_URL",
                                                                    DEFAULT_BASE_URL),
                stripe_module=stripe_module)
        except BillingError as err:
            raise HTTPException(status_code=400, detail={
                "error": "checkout_failed", "mode": TEST_MODE_LABEL,
                "detail": str(err)}) from err

    @wrapper_app.post("/api/billing/webhook")
    async def post_webhook(request: Request) -> Dict[str, Any]:
        payload = await request.body()
        signature = request.headers.get("stripe-signature", "")
        try:
            event = webhooks.verify_event(payload, signature,
                                          os.environ["STRIPE_WEBHOOK_SECRET"])
        except webhooks.WebhookVerificationError as err:
            raise HTTPException(status_code=400, detail={
                "error": "invalid_signature", "mode": TEST_MODE_LABEL,
                "detail": str(err)}) from err
        return {"received": True, "mode": TEST_MODE_LABEL,
                **webhooks.apply_event(event, store)}

    @wrapper_app.post("/api/billing/keys")
    def post_keys(body: KeyIssueRequest, request: Request) -> Dict[str, Any]:
        subject = body.subject or request.headers.get("X-U1-Subject")
        if not subject:
            raise HTTPException(status_code=422, detail={
                "error": "subject_required", "mode": TEST_MODE_LABEL,
                "detail": "key issuance needs a subject (body or X-U1-Subject header)"})
        entitlement = store.get_entitlement(subject)
        if (entitlement is None or entitlement["status"] != "active"
                or entitlement["plan"] not in PAID_PLAN_IDS):
            # Fail closed: keys exist only for an active paid subscription.
            raise HTTPException(status_code=402, detail={
                "error": "paid_plan_required", "mode": TEST_MODE_LABEL,
                "plan": (entitlement or {}).get("plan", "observer")})
        return api_keys.issue_key(store, subject, entitlement["plan"])

    @wrapper_app.delete("/api/billing/keys/{key_id}")
    def delete_key(key_id: str, request: Request) -> Dict[str, Any]:
        subject = request.headers.get("X-U1-Subject")
        if not subject:
            raise HTTPException(status_code=422, detail={
                "error": "subject_required", "mode": TEST_MODE_LABEL})
        if not store.revoke_key_for_subject(key_id, subject):
            raise HTTPException(status_code=404, detail={
                "error": "unknown_key", "key_id": key_id, "mode": TEST_MODE_LABEL})
        return {"revoked": True, "key_id": key_id, "mode": TEST_MODE_LABEL}

    @wrapper_app.get("/api/billing/keys")
    def get_keys(request: Request) -> List[Dict[str, Any]]:
        subject = request.query_params.get("subject") or request.headers.get("X-U1-Subject")
        if not subject:
            raise HTTPException(status_code=422, detail={
                "error": "subject_required", "mode": TEST_MODE_LABEL})
        return [{"key_id": k["key_id"], "plan": k["plan"], "status": k["status"],
                 "created_at": k["created_at"],
                 "usage_this_hour": store.usage_this_window(k["key_id"])}
                for k in store.list_keys(subject)]

    @wrapper_app.post("/api/v1/run")
    def api_run(req: RunRequest, request: Request) -> Dict[str, Any]:
        presented = request.headers.get("X-API-Key", "")
        record = api_keys.authenticate(store, presented)
        if api_keys.is_revoked(record):
            # Fail closed before any harness work; no distinction leaks to callers.
            raise HTTPException(status_code=401, detail={
                "error": "invalid_api_key", "mode": TEST_MODE_LABEL})
        plan = PLANS[record["plan"]]
        run_kind = ent.STRUCTURED if req.scenario is None else ent.PRESET
        if run_kind == ent.STRUCTURED and not plan.structured_runs:
            raise HTTPException(status_code=403, detail={
                "error": "upgrade_required", "plan": plan.plan_id,
                "mode": TEST_MODE_LABEL,
                "detail": f"structured runs need Enterprise — upgrade at "
                          f"/api/billing/checkout?plan=enterprise ({TEST_MODE_LABEL})"})
        if not api_keys.meter(store, record, plan.api_rate_cap_per_hour or 0):
            raise HTTPException(status_code=429, detail={
                "error": "rate_capped", "plan": plan.plan_id, "mode": TEST_MODE_LABEL,
                "detail": f"cap is {plan.api_rate_cap_per_hour}/hour ({TEST_MODE_LABEL})"})
        return _execute(req)

    return wrapper_app

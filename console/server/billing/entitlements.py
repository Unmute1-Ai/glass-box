"""The billing-side entitlement checker — plugs into the wrapper's hook.

Implements the EntitlementChecker protocol from server.entitlements. Access
decisions only: a refusal happens BEFORE the harness runs and never changes
what a permitted run returns. Payment failure denies; it never alters run
behavior. Every denial carries the test-mode upgrade link per spec.
"""
import contextvars
from typing import Callable, Optional

from server.billing import plans
from server.billing.plans import (STATUS_ACTIVE, TEST_MODE_LABEL, upgrade_link)
from server.billing.store import BillingStore
from server.entitlements import EntitlementDecision

# Console requests carry their caller identity via middleware; the wrapper's
# hook passes subject=None, so the checker resolves identity here.
current_subject: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar(
    "u1_billing_subject", default=None)


class StripeEntitlementChecker:
    """Gate runs on the webhook-fed entitlement cache. Fails closed."""

    def __init__(self, store: BillingStore,
                 subject_resolver: Optional[Callable[[], Optional[str]]] = None):
        self._store = store
        self._subject_resolver = subject_resolver or current_subject.get

    def check(self, subject: Optional[str], run_kind: str) -> EntitlementDecision:
        subj = subject or self._subject_resolver()
        if subj is None:
            # No identity at all: treat as an anonymous Observer, still capped.
            subj = "anonymous"

        entitlement = self._store.get_entitlement(subj)  # storage errors propagate → deny
        if entitlement is not None and entitlement["status"] != STATUS_ACTIVE:
            # Payment failure blocks access entirely — Observer allowances included.
            return EntitlementDecision(
                allowed=False, plan=entitlement["plan"],
                reason=f"payment_failed: subscription is '{entitlement['status']}' — "
                       f"update billing at {upgrade_link(entitlement['plan'])}")

        plan = (plans.PLANS.get(entitlement["plan"], plans.DEFAULT_PLAN)
                if entitlement and entitlement["status"] == STATUS_ACTIVE
                else plans.DEFAULT_PLAN)

        if run_kind == "structured":
            if not plan.structured_runs:
                return EntitlementDecision(
                    allowed=False, plan=plan.plan_id,
                    reason=f"upgrade_required: structured custom runs need Enterprise, "
                           f"upgrade at {upgrade_link('enterprise')}")
            return EntitlementDecision(allowed=True, plan=plan.plan_id)

        # preset runs
        if plan.daily_preset_cap is None:
            return EntitlementDecision(allowed=True, plan=plan.plan_id)

        used = self._store.daily_run_count(subj)
        if used >= plan.daily_preset_cap:
            return EntitlementDecision(
                allowed=False, plan=plan.plan_id,
                reason=f"free_daily_cap_reached: {plan.daily_preset_cap} runs/day on the "
                       f"{plan.name} tier — upgrade at {upgrade_link('operator')}")
        # Count at allow-time: the gate is the entitlement check, and a run that
        # the harness errors on still consumed the visitor's slot (fail-closed).
        self._store.record_daily_run(subj)
        return EntitlementDecision(allowed=True, plan=plan.plan_id)


def plan_surface() -> dict:
    """The tier table for the plans endpoint — every surface labeled test mode."""
    return {
        "mode": TEST_MODE_LABEL,
        "tiers": [
            {
                "plan_id": p.plan_id,
                "name": p.name,
                "price_note": p.price_note,
                "daily_preset_cap": p.daily_preset_cap,
                "api_access": p.api_access,
                "api_rate_cap_per_hour": p.api_rate_cap_per_hour,
                "structured_runs": p.structured_runs,
                "webhook_access": p.webhook_access,
                "run_history": p.run_history,
            }
            for p in plans.PLANS.values()
        ],
    }

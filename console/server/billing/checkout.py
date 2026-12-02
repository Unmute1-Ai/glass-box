"""Stripe Checkout session creation — test mode only.

The stripe module is injected (or lazily imported) so tests can supply a fake;
no call here ever touches the network without the caller configuring real keys.
"""
from typing import Any, Dict, Optional

from server.billing.plans import (BillingError, PAID_PLAN_IDS, Plan, PLANS,
                                  TEST_MODE_LABEL, price_id_for)

SUCCESS_PATH = "/?checkout=success"
CANCEL_PATH = "/?checkout=cancelled"


def _load_stripe() -> Any:
    try:
        import stripe
    except ImportError as err:  # pragma: no cover - dependency is in requirements
        raise BillingError("the stripe package is required for billing") from err
    return stripe


def create_checkout_session(plan_id: str, subject: str, base_url: str,
                            stripe_module: Optional[Any] = None) -> Dict[str, Any]:
    """Open a Stripe Checkout session for one paid plan.

    The subject rides in client_reference_id and metadata so webhook events can
    be matched back to the entitlement cache without parsing emails.
    """
    if plan_id not in PAID_PLAN_IDS:
        raise BillingError(f"plan '{plan_id}' is not a paid plan — checkout is for "
                           f"{' and '.join(PAID_PLAN_IDS)} ({TEST_MODE_LABEL})")
    plan: Plan = PLANS[plan_id]
    stripe = stripe_module or _load_stripe()
    try:
        session = stripe.checkout.Session.create(
            mode="subscription",
            client_reference_id=subject,
            metadata={"subject": subject, "plan": plan_id},
            line_items=[{"price": price_id_for(plan), "quantity": 1}],
            success_url=f"{base_url}{SUCCESS_PATH}",
            cancel_url=f"{base_url}{CANCEL_PATH}",
        )
    except BillingError:
        raise
    except Exception as err:  # stripe errors are upstream failures, not harness errors
        raise BillingError(f"stripe checkout session creation failed: {err}") from err
    return {
        "checkout_url": session.url,
        "session_id": session.id,
        "plan": plan_id,
        "mode": TEST_MODE_LABEL,
    }

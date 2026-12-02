"""Stripe webhook handling — signature verification and entitlement-cache writes.

The webhook is the ONLY writer of the entitlement cache. Events are matched
back to subjects through the metadata that checkout attaches (subject, plan);
payment failures flip the cache to a blocked status, which denies access at the
entitlement hook. Verifying tests build real signed payloads so the signature
check is exercised, not mocked around.
"""
import json
import logging
from typing import Any, Dict, Optional

from server.billing import plans
from server.billing.store import BillingStore

logger = logging.getLogger("server.billing")


class WebhookVerificationError(ValueError):
    """The signature header does not verify against the webhook secret."""


def verify_event(payload: bytes, signature_header: str, secret: str) -> Dict[str, Any]:
    """Verify a Stripe signature and return the event as a dict."""
    import stripe
    try:
        stripe.Webhook.construct_event(payload, signature_header, secret)
    except Exception as err:
        raise WebhookVerificationError(f"webhook signature verification failed: {err}") from err
    # Signature verified; parse the same bytes for handling.
    return json.loads(payload)


def _subject_from(obj: Dict[str, Any]) -> Optional[str]:
    metadata = obj.get("metadata") or {}
    subject = metadata.get("subject") or obj.get("client_reference_id")
    if subject:
        return subject
    # invoices carry subscription details rather than our metadata directly
    sub_details = obj.get("subscription_details") or {}
    sub_metadata = sub_details.get("metadata") or {}
    return sub_metadata.get("subject")


def apply_event(event: Dict[str, Any], store: BillingStore) -> Dict[str, Any]:
    """Apply one verified event to the entitlement cache.

    Returns a small summary for the HTTP response; unknown event types are
    acknowledged without touching the cache.
    """
    event_type = event.get("type", "")
    obj = (event.get("data") or {}).get("object") or {}
    subject = _subject_from(obj)

    if event_type == "checkout.session.completed":
        if not subject:
            logger.warning("checkout.session.completed without subject metadata: %s",
                           event.get("id"))
            return {"handled": False, "reason": "missing subject metadata"}
        plan_id = (obj.get("metadata") or {}).get("plan", "")
        if plan_id not in plans.PAID_PLAN_IDS:
            return {"handled": False, "reason": f"unrecognized plan '{plan_id}'"}
        store.set_entitlement(subject, plan_id, plans.STATUS_ACTIVE,
                              customer_id=obj.get("customer"))
        return {"handled": True, "subject": subject, "plan": plan_id,
                "status": plans.STATUS_ACTIVE}

    if event_type in ("customer.subscription.updated", "customer.subscription.deleted"):
        if not subject:
            return {"handled": False, "reason": "missing subject metadata"}
        status = obj.get("status", "")
        if status in plans.BLOCKED_STATUSES:
            cached = store.get_entitlement(subject)
            plan_id = (cached or {}).get("plan", "observer")
            store.set_entitlement(subject, plan_id, status)
            return {"handled": True, "subject": subject, "status": status}
        if status == plans.STATUS_ACTIVE:
            plan_id = (obj.get("metadata") or {}).get("plan", "")
            if plan_id not in plans.PAID_PLAN_IDS:
                plan_id = (store.get_entitlement(subject) or {}).get("plan", "observer")
            store.set_entitlement(subject, plan_id, plans.STATUS_ACTIVE)
            return {"handled": True, "subject": subject, "status": plans.STATUS_ACTIVE}
        return {"handled": False, "reason": f"unhandled subscription status '{status}'"}

    if event_type == "invoice.payment_failed":
        if not subject:
            return {"handled": False, "reason": "missing subject metadata"}
        cached = store.get_entitlement(subject)
        plan_id = (cached or {}).get("plan", "observer")
        store.set_entitlement(subject, plan_id, plans.STATUS_PAST_DUE)
        return {"handled": True, "subject": subject, "status": plans.STATUS_PAST_DUE}

    return {"handled": False, "reason": f"ignored event type '{event_type}'"}

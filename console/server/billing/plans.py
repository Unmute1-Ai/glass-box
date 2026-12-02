"""Tier definitions — the single source of truth for plan limits.

Prices are Stripe test-mode placeholders per the OD-3 spec; the amount lives in
Stripe, not here. This module only maps a tier to its behavior: what a plan may
run, whether it gets an API key, and how that key is rate-capped. All gating
decisions flow from these definitions so a tier change is a one-table edit.
"""
from dataclasses import dataclass
import os
from typing import Optional

TEST_MODE_LABEL = "test mode"

# Reason codes embedded in denial payloads. The free-tier one carries the
# upgrade link the spec requires on daily-cap refusal.
UPGRADE_PATH = "/api/billing/checkout"


class BillingError(RuntimeError):
    """A billing-layer configuration or Stripe failure — never a harness error."""


@dataclass(frozen=True)
class Plan:
    plan_id: str
    name: str
    price_note: str                      # display only; the real price lives in Stripe
    price_env_var: Optional[str]         # Stripe price ID env var (paid tiers)
    daily_preset_cap: Optional[int]      # Observer's runs/day cap; None = unlimited
    api_access: bool
    api_rate_cap_per_hour: Optional[int]  # metered-key ceiling; None = no API
    structured_runs: bool                # custom state/action runs
    webhook_access: bool
    run_history: bool


OBSERVER = Plan(
    plan_id="observer",
    name="Observer",
    price_note="$0",
    price_env_var=None,
    daily_preset_cap=5,
    api_access=False,
    api_rate_cap_per_hour=None,
    structured_runs=False,
    webhook_access=False,
    run_history=False,
)

OPERATOR = Plan(
    plan_id="operator",
    name="Operator",
    price_note="$29/mo",
    price_env_var="STRIPE_PRICE_OPERATOR",
    daily_preset_cap=None,
    api_access=True,
    api_rate_cap_per_hour=60,            # low rate cap per spec
    structured_runs=False,
    webhook_access=False,
    run_history=True,
)

ENTERPRISE = Plan(
    plan_id="enterprise",
    name="Enterprise",
    price_note="$499/mo",
    price_env_var="STRIPE_PRICE_ENTERPRISE",
    daily_preset_cap=None,
    api_access=True,
    api_rate_cap_per_hour=600,           # high cap per spec
    structured_runs=True,
    webhook_access=True,
    run_history=True,
)

PLANS: dict = {p.plan_id: p for p in (OBSERVER, OPERATOR, ENTERPRISE)}
PAID_PLAN_IDS = ("operator", "enterprise")

DEFAULT_PLAN = OBSERVER

# Entitlement statuses the webhook cache can hold. Anything not ACTIVE blocks
# access — payment failure fails closed, it never downgrades run behavior.
STATUS_ACTIVE = "active"
STATUS_PAST_DUE = "past_due"
STATUS_CANCELED = "canceled"
STATUS_UNPAID = "unpaid"
BLOCKED_STATUSES = frozenset({STATUS_PAST_DUE, STATUS_CANCELED, STATUS_UNPAID})


def price_id_for(plan: Plan) -> str:
    """The Stripe price ID for a paid plan, read from the environment."""
    if plan.price_env_var is None:
        raise BillingError(f"plan {plan.plan_id} is not a paid plan")
    price_id = os.environ.get(plan.price_env_var, "")
    if not price_id:
        raise BillingError(
            f"{plan.price_env_var} is not set — create the {plan.name} test price in "
            f"Stripe and export its price ID (test mode)")
    return price_id


def upgrade_link(plan_id: str = "operator") -> str:
    """Deterministic upgrade pointer carried in denial reasons per spec."""
    return f"{UPGRADE_PATH}?plan={plan_id} ({TEST_MODE_LABEL})"

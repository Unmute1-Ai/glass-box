"""Billing layer tests — Stripe mocked at the module seam, signatures real.

Run from console/server:
    python -m pytest tests/test_billing.py -q

Covers the OD-3 verifying cases: checkout completion, entitlement flip via
webhook, free-tier daily cap refusal with upgrade link, metered key pass,
revoked-key fail-closed, payment-failure blocking, and test-mode labeling.
"""
import hashlib
import hmac
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # console/ — parent of the server package

from server.billing.checkout import create_checkout_session  # noqa: E402
from server.billing.plans import BillingError, TEST_MODE_LABEL  # noqa: E402
from server.billing.store import BillingStore, key_hash  # noqa: E402

WEBHOOK_SECRET = "whsec_test_secret"
OPERATOR_SUBJECT = "operator@example.com"
ENTERPRISE_SUBJECT = "enterprise@example.com"

OPERATOR_CHECKOUT_EVENT = {
    "id": "evt_checkout_1",
    "type": "checkout.session.completed",
    "data": {"object": {
        "id": "cs_test_1", "object": "checkout.session",
        "customer": "cus_test_1",
        "client_reference_id": OPERATOR_SUBJECT,
        "metadata": {"subject": OPERATOR_SUBJECT, "plan": "operator"},
    }},
}


class FakeCheckoutSession:
    """Records the create() kwargs; returns a session-shaped namespace."""
    last_kwargs = None

    @staticmethod
    def create(**kwargs):
        FakeCheckoutSession.last_kwargs = kwargs
        return SimpleNamespace(id="cs_test_1", url="https://stripe.test/checkout")


def signed_payload(event: dict, secret: str = WEBHOOK_SECRET) -> tuple:
    """A real Stripe-format signature header: t=<ts>,v1=<HMAC-SHA256(ts.payload)>."""
    payload = json.dumps(event).encode("utf-8")
    timestamp = int(time.time())
    mac = hmac.new(secret.encode("utf-8"), f"{timestamp}.".encode("utf-8") + payload,
                   hashlib.sha256).hexdigest()
    return payload, f"t={timestamp},v1={mac}"


def activate(client: TestClient, event: dict) -> dict:
    payload, signature = signed_payload(event)
    res = client.post("/api/billing/webhook", content=payload,
                      headers={"stripe-signature": signature,
                               "content-type": "application/json"})
    assert res.status_code == 200, res.text
    return res.json()


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_placeholder")
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", WEBHOOK_SECRET)
    monkeypatch.setenv("STRIPE_PRICE_OPERATOR", "price_test_operator")
    monkeypatch.setenv("STRIPE_PRICE_ENTERPRISE", "price_test_enterprise")
    return tmp_path, monkeypatch


@pytest.fixture()
def client(env):
    tmp_path, _ = env
    from server.billing.integrate import create_billing_app
    fake_stripe = SimpleNamespace(checkout=SimpleNamespace(Session=FakeCheckoutSession))
    app = create_billing_app(ledger_path=str(tmp_path / "ledger.sqlite3"),
                             billing_store=BillingStore(str(tmp_path / "billing.sqlite3")),
                             base_url="https://console.test",
                             stripe_module=fake_stripe)
    return TestClient(app)


def run_preset(client: TestClient, scenario: str = "S1", **headers):
    return client.post("/api/run", json={"scenario": scenario}, headers=headers)


class TestCheckout:
    def test_checkout_session_created_with_test_mode_label(self, client):
        res = client.post("/api/billing/checkout",
                          json={"plan": "operator", "subject": OPERATOR_SUBJECT})
        assert res.status_code == 200
        body = res.json()
        assert body["mode"] == TEST_MODE_LABEL == "test mode"
        assert body["checkout_url"].startswith("https://")
        assert body["session_id"] == "cs_test_1"

    def test_checkout_attaches_subject_and_plan_metadata(self, client):
        client.post("/api/billing/checkout",
                    json={"plan": "enterprise", "subject": ENTERPRISE_SUBJECT})
        kwargs = FakeCheckoutSession.last_kwargs
        assert kwargs["client_reference_id"] == ENTERPRISE_SUBJECT
        assert kwargs["metadata"] == {"subject": ENTERPRISE_SUBJECT, "plan": "enterprise"}
        assert kwargs["mode"] == "subscription"

    def test_free_plan_has_no_checkout(self, client):
        with pytest.raises(BillingError):
            create_checkout_session("observer", "x@example.com", "https://console.test")

    def test_unknown_plan_rejected(self, client):
        res = client.post("/api/billing/checkout",
                          json={"plan": "deluxe", "subject": "x@example.com"})
        assert res.status_code == 400

    def test_missing_price_env_fails_closed(self, client, monkeypatch):
        monkeypatch.delenv("STRIPE_PRICE_OPERATOR", raising=False)
        res = client.post("/api/billing/checkout",
                          json={"plan": "operator", "subject": OPERATOR_SUBJECT})
        assert res.status_code == 400
        assert "STRIPE_PRICE_OPERATOR" in res.json()["detail"]["detail"]


class TestWebhookEntitlementFlip:
    def test_completed_checkout_activates_operator(self, client, env):
        body = activate(client, OPERATOR_CHECKOUT_EVENT)
        assert body["handled"] is True and body["plan"] == "operator"
        # Unlimited preset runs beyond the Observer cap of 5.
        for _ in range(7):
            assert run_preset(client, **{"X-U1-Subject": OPERATOR_SUBJECT}).status_code == 200

    def test_bad_signature_rejected_and_cache_untouched(self, client, env):
        payload, _ = signed_payload(OPERATOR_CHECKOUT_EVENT)
        res = client.post("/api/billing/webhook", content=payload,
                          headers={"stripe-signature": "t=1,v1=deadbeef",
                                   "content-type": "application/json"})
        assert res.status_code == 400
        # Without the flip, the 6th Observer run is capped.
        statuses = [run_preset(client, **{"X-U1-Subject": "newbie@example.com"}).status_code
                    for _ in range(6)]
        assert statuses == [200] * 5 + [402]

    def test_subscription_update_and_cancellation_block_access(self, client, env):
        activate(client, OPERATOR_CHECKOUT_EVENT)
        past_due = {"type": "customer.subscription.updated",
                    "data": {"object": {"id": "sub_1", "status": "past_due",
                                        "metadata": {"subject": OPERATOR_SUBJECT}}}}
        activate(client, past_due)
        res = run_preset(client, **{"X-U1-Subject": OPERATOR_SUBJECT})
        assert res.status_code == 402  # blocked, not downgraded to Observer allowances


class TestFreeTierDailyCap:
    def test_sixth_run_refused_with_upgrade_link(self, client, env):
        statuses = [run_preset(client, **{"X-U1-Subject": "free@example.com"}).status_code
                    for _ in range(6)]
        assert statuses == [200] * 5 + [402]
        reason = client.post("/api/run", json={"scenario": "S1"},
                             headers={"X-U1-Subject": "free@example.com"}
                             ).json()["detail"]["reason"]
        assert "free_daily_cap_reached" in reason
        assert "/api/billing/checkout?plan=operator" in reason  # upgrade link per spec
        assert "test mode" in reason

    def test_cap_is_per_subject(self, client, env):
        assert run_preset(client, **{"X-U1-Subject": "a@x.com"}).status_code == 200
        assert run_preset(client, **{"X-U1-Subject": "b@x.com"}).status_code == 200

    def test_paid_subject_is_not_capped(self, client, env):
        activate(client, OPERATOR_CHECKOUT_EVENT)
        statuses = [run_preset(client, **{"X-U1-Subject": OPERATOR_SUBJECT}).status_code
                    for _ in range(10)]
        assert set(statuses) == {200}


class TestApiKeys:
    def issue(self, client: TestClient, subject: str) -> dict:
        res = client.post("/api/billing/keys", json={"subject": subject})
        assert res.status_code == 200, res.text
        return res.json()

    def test_key_issuance_requires_active_paid_plan(self, client, env):
        res = client.post("/api/billing/keys", json={"subject": "free@example.com"})
        assert res.status_code == 402  # fail closed for Observer
        activate(client, OPERATOR_CHECKOUT_EVENT)
        issued = self.issue(client, OPERATOR_SUBJECT)
        assert issued["key"].startswith("u1_test_")
        assert issued["mode"] == TEST_MODE_LABEL

    def test_metered_key_pass(self, client, env):
        activate(client, OPERATOR_CHECKOUT_EVENT)
        issued = self.issue(client, OPERATOR_SUBJECT)
        res = client.post("/api/v1/run", json={"scenario": "S1"},
                          headers={"X-API-Key": issued["key"]})
        assert res.status_code == 200
        body = res.json()
        assert body["scenario"] == "S1"
        assert body["scoreboard"]["audit_integrity"] == "VALID"  # verbatim harness output
        listing = client.get("/api/billing/keys?subject=" + OPERATOR_SUBJECT).json()
        assert listing[0]["usage_this_hour"] == 1

    def test_operator_key_cannot_run_structured(self, client, env):
        activate(client, OPERATOR_CHECKOUT_EVENT)
        issued = self.issue(client, OPERATOR_SUBJECT)
        res = client.post("/api/v1/run", json={
            "state": {"interpretation": "x", "confidence": 0.9,
                      "accessibilities": ["ASL"], "urgency": 2,
                      "meaning_graph": [["a", "b", "c"]]},
            "action": {"action_type": "send_message", "scope": "urn:u1:telephony:home",
                       "key": "outbox_last", "value": "sent"}},
            headers={"X-API-Key": issued["key"]})
        assert res.status_code == 403
        assert "plan=enterprise" in res.json()["detail"]["detail"]

    def test_enterprise_key_runs_structured(self, client, env):
        enterprise_event = {
            "id": "evt_checkout_2",
            "type": "checkout.session.completed",
            "data": {"object": {
                "id": "cs_test_2", "object": "checkout.session",
                "customer": "cus_test_2",
                "metadata": {"subject": ENTERPRISE_SUBJECT, "plan": "enterprise"},
            }},
        }
        activate(client, enterprise_event)
        issued = self.issue(client, ENTERPRISE_SUBJECT)
        res = client.post("/api/v1/run", json={
            "state": {"interpretation": "x", "confidence": 0.9,
                      "accessibilities": ["ASL"], "urgency": 2,
                      "meaning_graph": [["a", "b", "c"]]},
            "action": {"action_type": "send_message", "scope": "urn:u1:telephony:home",
                       "key": "outbox_last", "value": "sent"}},
            headers={"X-API-Key": issued["key"]})
        assert res.status_code == 200

    def test_revoked_key_fails_closed(self, client, env):
        activate(client, OPERATOR_CHECKOUT_EVENT)
        issued = self.issue(client, OPERATOR_SUBJECT)
        assert client.post("/api/v1/run", json={"scenario": "S1"},
                           headers={"X-API-Key": issued["key"]}).status_code == 200

        res = client.delete(f"/api/billing/keys/{issued['key_id']}",
                            headers={"X-U1-Subject": OPERATOR_SUBJECT})
        assert res.status_code == 200 and res.json()["revoked"] is True

        denied = client.post("/api/v1/run", json={"scenario": "S1"},
                             headers={"X-API-Key": issued["key"]})
        assert denied.status_code == 401  # fail closed after revocation

    def test_unknown_key_fails_closed(self, client, env):
        res = client.post("/api/v1/run", json={"scenario": "S1"},
                          headers={"X-API-Key": "u1_test_nope"})
        assert res.status_code == 401

    def test_missing_key_fails_closed(self, client, env):
        assert client.post("/api/v1/run", json={"scenario": "S1"}).status_code == 401

    def test_keys_stored_hashed_only(self, client, env, tmp_path):
        activate(client, OPERATOR_CHECKOUT_EVENT)
        issued = self.issue(client, OPERATOR_SUBJECT)
        raw = (tmp_path / "billing.sqlite3").read_bytes()
        assert issued["key"].encode() not in raw  # plaintext never hits disk
        store = BillingStore(str(tmp_path / "billing.sqlite3"))
        assert store.get_key_by_hash(key_hash(issued["key"])) is not None


class TestPaymentFailureBlocksAccess:
    def test_invoice_payment_failed_blocks_runs(self, client, env):
        activate(client, OPERATOR_CHECKOUT_EVENT)
        assert run_preset(client, **{"X-U1-Subject": OPERATOR_SUBJECT}).status_code == 200

        failure = {"id": "evt_invoice_1", "type": "invoice.payment_failed",
                   "data": {"object": {
                       "id": "in_1", "object": "invoice", "subscription": "sub_1",
                       "subscription_details": {"metadata": {
                           "subject": OPERATOR_SUBJECT, "plan": "operator"}}}}}
        body = activate(client, failure)
        assert body["status"] == "past_due"

        res = run_preset(client, **{"X-U1-Subject": OPERATOR_SUBJECT})
        assert res.status_code == 402  # access blocked — before the harness runs
        assert "payment_failed" in res.json()["detail"]["reason"]


class TestBillingSurface:
    def test_plans_endpoint_labeled_test_mode(self, client, env):
        res = client.get("/api/billing/plans")
        assert res.status_code == 200
        body = res.json()
        assert body["mode"] == TEST_MODE_LABEL == "test mode"
        tiers = {t["plan_id"]: t for t in body["tiers"]}
        assert set(tiers) == {"observer", "operator", "enterprise"}
        assert tiers["observer"]["daily_preset_cap"] == 5 and tiers["observer"]["api_access"] is False
        assert tiers["operator"]["api_rate_cap_per_hour"] == 60
        assert tiers["enterprise"]["structured_runs"] is True
        assert tiers["enterprise"]["price_note"] == "$499/mo"


class TestEnvFailClosed:
    def test_missing_required_env_raises_at_startup(self, env, monkeypatch):
        tmp_path, _ = env
        monkeypatch.delenv("STRIPE_SECRET_KEY")
        from server.billing.integrate import create_billing_app
        with pytest.raises(RuntimeError, match="STRIPE_SECRET_KEY"):
            create_billing_app(ledger_path=str(tmp_path / "l.sqlite3"),
                               billing_store=BillingStore(str(tmp_path / "b.sqlite3")))

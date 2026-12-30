import { test } from 'node:test';
import assert from 'node:assert/strict';
import { canonicalize, hashCanonical, b64url, utf8 } from '../u1siq/canonical.ts';
import { Approver } from '../u1siq/consent.ts';
import { U1SiQEnforcer } from '../u1siq/enforcer.ts';
import { EvidenceStore, U1SiQGate } from '../u1siq/gate.ts';
import { MemoryConsumedStore, MemoryLedger } from '../u1siq/ledger.ts';
import type { ActionEnvelope, GatePolicy } from '../u1siq/types.ts';
import { GhostBridgeError, GhostQuantumBridge, type GhostRiskAttestationBody, type SignedGhostRiskAttestation } from './bridge.ts';

const T0 = 1_800_000_000_000;
const POLICY: GatePolicy = {
  version: 'ghost-u1siq-bridge-test-1',
  actions: { 'message.send': { tier: 'TIER_2_EXTERNAL', allowedResources: ['care-team'] } },
  duress: { maxTension: 0.7, minSignalQuality: 0.6, maxAgeMs: 30_000, onNoUsableSignal: 'require_strong_presence' },
  evidenceRequiredFrom: 'TIER_1_WRITE',
  duressRequiredFrom: 'TIER_3_IRREVERSIBLE',
  consentRequiredFrom: 'TIER_2_EXTERNAL',
  receiptTtlMs: 30_000,
};

async function setup() {
  let now = T0;
  const clock = () => now;
  const ledger = new MemoryLedger();
  const evidence = new EvidenceStore();
  const human = await Approver.create('human-approver', clock);
  const gate = await U1SiQGate.create({
    policy: POLICY, ledger, evidence,
    approvers: new Map([[human.approverId, { publicKey: human.publicKey, maxTier: 'TIER_3_IRREVERSIBLE' as const }]]),
    now: clock,
  });
  const enforcer = new U1SiQEnforcer({
    keyring: new Map([[gate.keyId, gate.publicKey]]),
    ledger, consumed: new MemoryConsumedStore(), now: clock,
  });
  const ghostPair = await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']) as CryptoKeyPair;
  const bridge = new GhostQuantumBridge({
    gate, enforcer, evidence,
    ghostKeys: new Map([['ghost-risk-service', ghostPair.publicKey]]),
    now: clock, maxAttestationTtlMs: 30_000,
  });
  const envelope = (): ActionEnvelope => ({
    proposalId: 'proposal-001',
    agentId: 'ghost-agent-01',
    action: 'message.send',
    targetResource: 'care-team',
    parameters: { body: 'Please contact the requester.' },
    evidenceHashes: [],
    createdAt: T0,
  });
  async function signAttestation(e: ActionEnvelope, over: Partial<GhostRiskAttestationBody> = {}) {
    const body: GhostRiskAttestationBody = {
      schemaVersion: 'ghost-risk-attestation/v1',
      issuer: 'ghost-risk-service',
      proposalId: e.proposalId,
      envelopeHash: await hashCanonical(e),
      decision: 'approve',
      approved: true,
      checks: [{ name: 'risk_policy', ok: true, detail: 'All configured checks passed.' }],
      issuedAt: now,
      expiresAt: now + 20_000,
      nonce: crypto.randomUUID(),
      ...over,
    };
    const signature = b64url(await crypto.subtle.sign('Ed25519', ghostPair.privateKey, utf8(canonicalize(body))));
    return { ...body, signature } satisfies SignedGhostRiskAttestation;
  }
  async function consent(e: ActionEnvelope) {
    return human.approve(e.proposalId, await hashCanonical(e), 20_000, 'standard');
  }
  return { bridge, envelope, signAttestation, consent, advance: (ms: number) => (now += ms) };
}

async function expectBridgeError(p: Promise<unknown>, code: string | RegExp) {
  await assert.rejects(p, (err: unknown) => {
    assert.ok(err instanceof GhostBridgeError, String(err));
    if (typeof code === 'string') assert.equal(err.code, code);
    else assert.match(err.code, code);
    return true;
  });
}

test('valid Ghost approval is evidence-bound, then U1Si-Q consent authorizes one effect', async () => {
  const s = await setup();
  const original = s.envelope();
  const attestation = await s.signAttestation(original);
  const prepared = await s.bridge.prepare(original, attestation);
  assert.ok(prepared.envelope.evidenceHashes.includes(prepared.evidenceHash));
  assert.notEqual(prepared.envelopeHash, await hashCanonical(original));
  const approval = await s.consent(prepared.envelope);
  let effects = 0;
  const result = await s.bridge.execute(prepared.envelope, attestation, approval, () => ++effects);
  assert.equal(result.result, 1);
  assert.equal(result.receipt.decision, 'ALLOW');
  assert.equal(effects, 1);
  await expectBridgeError(s.bridge.execute(prepared.envelope, attestation, approval, () => ++effects), 'ghost_attestation_replayed');
  assert.equal(effects, 1);
});

test('Ghost veto blocks before U1-SiQ evaluation', async () => {
  const s = await setup();
  const e = s.envelope();
  const attestation = await s.signAttestation(e, {
    decision: 'veto', approved: false,
    checks: [{ name: 'risk_policy', ok: false, detail: 'Risk limit exceeded.' }],
  });
  await expectBridgeError(s.bridge.prepare(e, attestation), 'ghost_veto');
});

test('a signed approval containing any failed check is rejected', async () => {
  const s = await setup();
  const e = s.envelope();
  const attestation = await s.signAttestation(e, {
    checks: [{ name: 'liquidity', ok: true, detail: 'ok' }, { name: 'holder_risk', ok: false, detail: 'too concentrated' }],
  });
  await expectBridgeError(s.bridge.prepare(e, attestation), 'ghost_attestation_contains_failed_check');
});

test('unsigned or tampered Ghost decisions cannot be registered as evidence', async () => {
  const s = await setup();
  const e = s.envelope();
  const attestation = await s.signAttestation(e);
  await expectBridgeError(s.bridge.prepare(e, { ...attestation, approved: false }), 'ghost_decision_inconsistent');
  await expectBridgeError(s.bridge.prepare(e, { ...attestation, decision: 'veto', approved: false }), 'ghost_signature_invalid');
});

test('Ghost attestation bound to different action parameters is rejected', async () => {
  const s = await setup();
  const e = s.envelope();
  const attestation = await s.signAttestation(e);
  await expectBridgeError(s.bridge.prepare({ ...e, parameters: { body: 'changed after risk review' } }, attestation), 'ghost_envelope_hash_mismatch');
});

test('changed prepared action cannot reuse Ghost approval or human consent', async () => {
  const s = await setup();
  const e = s.envelope();
  const attestation = await s.signAttestation(e);
  const prepared = await s.bridge.prepare(e, attestation);
  const approval = await s.consent(prepared.envelope);
  await expectBridgeError(
    s.bridge.execute({ ...prepared.envelope, parameters: { body: 'new payload' } }, attestation, approval, () => 'bad'),
    'prepared_envelope_mismatch',
  );
});

test('missing U1-SiQ human consent denies even after Ghost approves', async () => {
  const s = await setup();
  const e = s.envelope();
  const attestation = await s.signAttestation(e);
  const prepared = await s.bridge.prepare(e, attestation);
  await expectBridgeError(s.bridge.execute(prepared.envelope, attestation, undefined, () => 'bad'), /^u1siq_denied:human_consent_required$/);
});

test('expired Ghost attestation cannot be prepared', async () => {
  const s = await setup();
  const e = s.envelope();
  const attestation = await s.signAttestation(e);
  s.advance(21_000);
  await expectBridgeError(s.bridge.prepare(e, attestation), 'ghost_attestation_expired_or_future');
});

test('same signed attestation cannot be rebound to another proposal', async () => {
  const s = await setup();
  const e = s.envelope();
  const attestation = await s.signAttestation(e);
  await expectBridgeError(s.bridge.prepare({ ...e, proposalId: 'proposal-002' }, attestation), 'ghost_proposal_mismatch');
});

test('U1-SiQ enforcer rejection does not run the effect', async () => {
  const s = await setup();
  const e = s.envelope();
  const attestation = await s.signAttestation(e);
  const prepared = await s.bridge.prepare(e, attestation);
  const approval = await s.consent(prepared.envelope);
  const forged = { ...approval, signature: 'not-a-signature' };
  let effects = 0;
  await expectBridgeError(s.bridge.execute(prepared.envelope, attestation, forged, () => ++effects), /^u1siq_denied:/);
  assert.equal(effects, 0);
});

test('prepare is idempotent for the same attestation and envelope', async () => {
  const s = await setup();
  const e = s.envelope();
  const attestation = await s.signAttestation(e);
  const first = await s.bridge.prepare(e, attestation);
  const second = await s.bridge.prepare(e, attestation);
  assert.equal(first.envelopeHash, second.envelopeHash);
  assert.equal(first.evidenceHash, second.evidenceHash);
});

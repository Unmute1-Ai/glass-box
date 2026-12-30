/**
 * Ghost Quantum -> U1-SiQ reference bridge.
 * Ghost approval is evidence, never permission. U1-SiQ independently authorizes.
 * Keep the gate, evidence ingest, bridge and enforcer outside the agent process.
 */
import { canonicalize, fromB64url, hashCanonical, utf8 } from '../u1siq/canonical.ts';
import { U1SiQEnforcer } from '../u1siq/enforcer.ts';
import { EvidenceStore, U1SiQGate } from '../u1siq/gate.ts';
import type { ConsentToken, ActionEnvelope, SignedReceipt } from '../u1siq/types.ts';

export interface GhostRiskCheck { name: string; ok: boolean; detail: string }
export interface GhostRiskAttestationBody {
  schemaVersion: 'ghost-risk-attestation/v1';
  issuer: string;
  proposalId: string;
  envelopeHash: string;
  decision: 'approve' | 'veto';
  approved: boolean;
  checks: GhostRiskCheck[];
  issuedAt: number;
  expiresAt: number;
  nonce: string;
}
export interface SignedGhostRiskAttestation extends GhostRiskAttestationBody { signature: string }
export interface PreparedAction {
  envelope: ActionEnvelope;
  envelopeHash: string;
  evidenceHash: string;
  attestationHash: string;
  expiresAt: number;
}
interface PendingAction extends PreparedAction {
  originalEnvelopeHash: string;
  state: 'prepared' | 'consumed';
}
export class GhostBridgeError extends Error {
  readonly code: string;
  constructor(code: string) { super(code); this.name = 'GhostBridgeError'; this.code = code; }
}
export interface GhostQuantumBridgeOptions {
  gate: U1SiQGate;
  enforcer: U1SiQEnforcer;
  /** Must be the exact EvidenceStore passed to U1SiQGate.create(). */
  evidence: EvidenceStore;
  /** Trusted issuer -> Ed25519 public key. Never agent-supplied. */
  ghostKeys: ReadonlyMap<string, CryptoKey>;
  now?: () => number;
  maxAttestationTtlMs?: number;
}

/**
 * In-memory reference pending/nonce store. Production must replace it with a
 * durable transactional store shared across bridge replicas.
 */
export class GhostQuantumBridge {
  #gate: U1SiQGate;
  #enforcer: U1SiQEnforcer;
  #evidence: EvidenceStore;
  #keys: ReadonlyMap<string, CryptoKey>;
  #now: () => number;
  #maxTtl: number;
  #pending = new Map<string, PendingAction>();
  #queue: Promise<unknown> = Promise.resolve();

  constructor(o: GhostQuantumBridgeOptions) {
    this.#gate = o.gate;
    this.#enforcer = o.enforcer;
    this.#evidence = o.evidence;
    this.#keys = new Map(o.ghostKeys);
    this.#now = o.now ?? Date.now;
    this.#maxTtl = o.maxAttestationTtlMs ?? 60_000;
    if (!Number.isFinite(this.#maxTtl) || this.#maxTtl <= 0) throw new GhostBridgeError('invalid_max_attestation_ttl');
  }

  /** Verify Ghost and register its signed decision as U1-SiQ evidence. */
  prepare(envelope: ActionEnvelope, attestation: SignedGhostRiskAttestation): Promise<PreparedAction> {
    const run = this.#queue.then(() => this.#prepare(envelope, attestation));
    this.#queue = run.then(() => undefined, () => undefined);
    return run;
  }

  /**
   * Consent must be signed over the exact envelope returned by prepare(),
   * including the Ghost attestation evidence hash.
   */
  execute<T>(
    envelope: ActionEnvelope,
    attestation: SignedGhostRiskAttestation,
    consent: ConsentToken | undefined,
    effect: () => T | Promise<T>,
  ): Promise<{ result: T; receipt: SignedReceipt }> {
    const run = this.#queue.then(() => this.#execute(envelope, attestation, consent, effect));
    this.#queue = run.then(() => undefined, () => undefined);
    return run;
  }

  async #prepare(envelope: ActionEnvelope, attestation: SignedGhostRiskAttestation): Promise<PreparedAction> {
    const verified = await this.#verifyAttestation(envelope, attestation);
    if (attestation.decision !== 'approve' || !attestation.approved) throw new GhostBridgeError('ghost_veto');
    if (attestation.checks.some((c) => c.ok !== true)) throw new GhostBridgeError('ghost_attestation_contains_failed_check');

    const existing = this.#pending.get(attestation.nonce);
    if (existing) {
      if (existing.state === 'consumed') throw new GhostBridgeError('ghost_attestation_replayed');
      if (existing.attestationHash !== verified.attestationHash ||
          existing.originalEnvelopeHash !== verified.originalEnvelopeHash) throw new GhostBridgeError('ghost_nonce_collision');
      return {
        envelope: structuredClone(existing.envelope), envelopeHash: existing.envelopeHash,
        evidenceHash: existing.evidenceHash, attestationHash: existing.attestationHash,
        expiresAt: existing.expiresAt,
      };
    }

    const evidenceHash = await this.#evidence.register(canonicalize(attestation));
    const hashes = Array.isArray(envelope.evidenceHashes) ? envelope.evidenceHashes : [];
    const boundEnvelope: ActionEnvelope = {
      ...structuredClone(envelope),
      evidenceHashes: [...new Set([...hashes, evidenceHash])],
    };
    const envelopeHash = await hashCanonical(boundEnvelope);
    const pending: PendingAction = {
      envelope: boundEnvelope, envelopeHash, evidenceHash,
      attestationHash: verified.attestationHash,
      originalEnvelopeHash: verified.originalEnvelopeHash,
      expiresAt: attestation.expiresAt, state: 'prepared',
    };
    this.#pending.set(attestation.nonce, pending);
    return {
      envelope: structuredClone(boundEnvelope), envelopeHash, evidenceHash,
      attestationHash: verified.attestationHash, expiresAt: attestation.expiresAt,
    };
  }

  async #execute<T>(
    envelope: ActionEnvelope,
    attestation: SignedGhostRiskAttestation,
    consent: ConsentToken | undefined,
    effect: () => T | Promise<T>,
  ): Promise<{ result: T; receipt: SignedReceipt }> {
    const verified = await this.#verifyAttestationSignature(attestation);
    const pending = this.#pending.get(attestation.nonce);
    if (!pending) throw new GhostBridgeError('action_not_prepared');
    if (pending.state === 'consumed') throw new GhostBridgeError('ghost_attestation_replayed');
    if (verified.attestationHash !== pending.attestationHash) throw new GhostBridgeError('attestation_changed_after_prepare');
    if (this.#now() > pending.expiresAt) throw new GhostBridgeError('ghost_attestation_expired');
    if (await hashCanonical(envelope) !== pending.envelopeHash) throw new GhostBridgeError('prepared_envelope_mismatch');
    if (attestation.decision !== 'approve' || !attestation.approved ||
        attestation.checks.some((c) => c.ok !== true)) throw new GhostBridgeError('ghost_veto');

    const receipt = await this.#gate.evaluate(envelope, consent);
    if (receipt.decision !== 'ALLOW') throw new GhostBridgeError('u1siq_denied:' + receipt.reasons.join(','));

    // Consume before the effect. A crash/effect failure requires a fresh approval.
    pending.state = 'consumed';
    const result = await this.#enforcer.execute(envelope, receipt, effect);
    return { result, receipt };
  }

  async #verifyAttestation(
    envelope: ActionEnvelope,
    attestation: SignedGhostRiskAttestation,
  ): Promise<{ attestationHash: string; originalEnvelopeHash: string }> {
    const verified = await this.#verifyAttestationSignature(attestation);
    const originalEnvelopeHash = await hashCanonical(envelope);
    if (attestation.proposalId !== envelope.proposalId) throw new GhostBridgeError('ghost_proposal_mismatch');
    if (attestation.envelopeHash !== originalEnvelopeHash) throw new GhostBridgeError('ghost_envelope_hash_mismatch');
    return { attestationHash: verified.attestationHash, originalEnvelopeHash };
  }

  async #verifyAttestationSignature(attestation: SignedGhostRiskAttestation): Promise<{ attestationHash: string }> {
    if (!attestation || typeof attestation !== 'object') throw new GhostBridgeError('ghost_attestation_missing');
    const { signature, schemaVersion, issuer, proposalId, envelopeHash, decision,
      approved, checks, issuedAt, expiresAt, nonce } = attestation;
    if (schemaVersion !== 'ghost-risk-attestation/v1') throw new GhostBridgeError('ghost_schema_unsupported');
    if (typeof issuer !== 'string' || !issuer.trim()) throw new GhostBridgeError('ghost_issuer_required');
    if (typeof proposalId !== 'string' || !proposalId.trim() ||
        typeof envelopeHash !== 'string' || !/^[0-9a-f]{64}$/.test(envelopeHash)) {
      throw new GhostBridgeError('ghost_binding_invalid');
    }
    if ((decision !== 'approve' && decision !== 'veto') || typeof approved !== 'boolean' ||
        approved !== (decision === 'approve')) throw new GhostBridgeError('ghost_decision_inconsistent');
    if (!Array.isArray(checks) || checks.length === 0 ||
        checks.some((c) => !c || typeof c.name !== 'string' || !c.name.trim() ||
          typeof c.ok !== 'boolean' || typeof c.detail !== 'string')) throw new GhostBridgeError('ghost_checks_invalid');
    if (new Set(checks.map((c) => c.name)).size !== checks.length) throw new GhostBridgeError('ghost_check_names_duplicated');
    if (!Number.isFinite(issuedAt) || !Number.isFinite(expiresAt) ||
        typeof nonce !== 'string' || !nonce.trim()) throw new GhostBridgeError('ghost_time_or_nonce_invalid');

    const now = this.#now();
    if (issuedAt > now + 5_000 || expiresAt <= now) throw new GhostBridgeError('ghost_attestation_expired_or_future');
    if (expiresAt <= issuedAt || expiresAt - issuedAt > this.#maxTtl) throw new GhostBridgeError('ghost_attestation_ttl_invalid');

    const key = this.#keys.get(issuer);
    if (!key || typeof signature !== 'string') throw new GhostBridgeError('ghost_issuer_untrusted');
    const { signature: _sig, ...body } = attestation;
    let valid = false;
    try { valid = await crypto.subtle.verify('Ed25519', key, fromB64url(signature), utf8(canonicalize(body))); }
    catch { valid = false; }
    if (!valid) throw new GhostBridgeError('ghost_signature_invalid');
    return { attestationHash: await hashCanonical(attestation) };
  }
}

/** Import a raw 32-byte Ed25519 public key encoded as base64url. */
export async function importGhostRiskPublicKey(rawBase64Url: string): Promise<CryptoKey> {
  const raw = fromB64url(rawBase64Url);
  if (raw.byteLength !== 32) throw new GhostBridgeError('ghost_public_key_invalid');
  return crypto.subtle.importKey('raw', raw, { name: 'Ed25519' }, true, ['verify']);
}

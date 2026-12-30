# Ghost Quantum × U1-SiQ Bridge

A reference integration that keeps both systems independent:

- **Ghost Quantum** proposes actions and supplies a domain-specific risk decision.
- **A trusted Ghost risk service** signs an attestation over the exact proposal and structured checks.
- **The bridge** verifies signature, issuer, freshness, decision, checks, proposal ID and original action hash.
- **U1-SiQ** independently verifies registered evidence, policy tier and human consent.
- **The U1-SiQ enforcer** checks the signed receipt, exact executed envelope, expiry, ledger chain and replay status before the effect.

Ghost approval is evidence, never permission. Ghost veto is final for that proposal. U1-SiQ can still deny a Ghost-approved action.

## Implemented

- Ed25519 verification for trusted Ghost issuers.
- Exact SHA-256 binding to the original U1-SiQ action envelope.
- Structured check validation, unique check names and fail-closed handling.
- Attestation expiry, future-clock-skew and maximum-TTL checks.
- Registration of the signed attestation in the exact EvidenceStore used by U1-SiQ.
- Human consent must bind to the evidence-enriched envelope returned by prepare().
- Serialized prepare/execute calls and one-time in-memory nonce consumption.
- U1-SiQ gate evaluation followed by U1-SiQ enforcer execution.
- Adversarial regression tests for vetoes, tampering, substitution, replay, expiry and missing consent.

## Status and boundary

This is a reference integration with synthetic tests. It does not connect to a live Ghost process, deploy a separate authorization service, or enable real external effects.

The current Ghost trading Auditor returns a structured decision (approved, decision, reasons, checks) but does not emit a cryptographic attestation. A trusted Ghost-side risk service must sign the GhostRiskAttestationBody contract. Its signing key must not be available to the LLM/agent or ordinary tool code. The current Ghost trading orchestrator is paper-oriented and is not a general-purpose execution authorization boundary.

## Integration sequence

1. Construct the original U1-SiQ ActionEnvelope.
2. Ghost evaluates that exact proposal.
3. A trusted risk service signs a SignedGhostRiskAttestation.
4. Call bridge.prepare(envelope, attestation).
5. Show the returned evidence-enriched envelope to the human approver. Display exact target and parameters, not a summary.
6. The approver signs the hash of that returned envelope with U1-SiQ Approver (production: passkey/WebAuthn or hardware-backed signer).
7. Call bridge.execute(prepared.envelope, attestation, consent, effect).
8. The bridge re-verifies Ghost, U1-SiQ evaluates the action, and the enforcer is the only route to the effect.

prepare() is idempotent for the same attestation and original envelope. It registers the signed attestation in the same EvidenceStore instance passed to U1SiQGate.create(). If a human has not approved yet, the prepared item remains pending until expiry.

## Attestation contract

The Ed25519 signature covers canonical JSON of every field except signature:

~~~json
{
  "schemaVersion": "ghost-risk-attestation/v1",
  "issuer": "ghost-risk-service",
  "proposalId": "proposal-001",
  "envelopeHash": "<sha256 of original ActionEnvelope>",
  "decision": "approve",
  "approved": true,
  "checks": [
    { "name": "risk_policy", "ok": true, "detail": "all configured checks passed" }
  ],
  "issuedAt": 1800000000000,
  "expiresAt": 1800000030000,
  "nonce": "<unique random nonce>",
  "signature": "<base64url Ed25519 signature>"
}
~~~

The signed decision must agree with approved. Checks must be non-empty, uniquely named, structurally valid and all pass for approval. Unknown issuer, malformed data, stale/future-dated or overlong attestations, changed proposals, invalid signatures, and vetoes fail closed.

## Deployment requirements

- Run Ghost agent, Ghost signing service, U1-SiQ gate, evidence ingest, bridge and enforcer in separate trust domains where practical. At minimum, isolate the signing key and U1-SiQ gate key from the agent.
- Expose only bridge RPC methods to the agent-facing runtime. Do not expose EvidenceStore.register(), U1SiQGate.evaluate(), human Approver private-key operations, or U1SiQEnforcer.execute() as agent tools.
- This reference uses in-memory pending/consumed state. Production requires a durable, transactional, atomic nonce/prepared-action store shared across bridge replicas. U1-SiQ's reference ledger is single-writer; use a transactional store for multi-process deployment.
- Persist and rotate trusted Ghost public keys by issuer/key ID. Use a managed key service for Ghost signing and U1-SiQ receipt signing.
- Human consent must be signed on the user's device after presenting the exact action. Do not infer consent from agent output, model confidence, emotion, voice, facial expression or a duress score.
- An ALLOW receipt is authorization, not proof that the external effect succeeded. Verify the result independently and append an execution outcome receipt in the application layer.
- This does not enable live trading or real payments. Do not connect it to funds or irreversible effects without a separate threat model, independent review and staged operational controls.

## Python signer integration

ghost_attestation_example.py is a trusted-service example. It requires cryptography and rfc8785. The signing key must stay outside the agent process. The caller must compute the original action envelope hash using RFC 8785 canonical JSON, matching U1-SiQ.

## Tests

From v3-agent-assurance/u1siq:

~~~bash
node --test ../ghost-quantum-bridge/bridge.test.ts
npm run typecheck
~~~

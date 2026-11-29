# Dr-Protocol ⇄ Dr-Blockchain Integration Contract

**Contract version:** 0.1.0
**Owner (this side):** Dr-Protocol — verification logic, cryptographic primitives, APIs, blockchain adapter (`internal/chaindrp`).
**Counterparty:** Dr-Blockchain — on-chain state, transactions, keepers, queries, governance (`chain/` in the Dr-Blockchain repository).

This contract is versioned. Any change to the wire behavior described here
requires a minor version bump and a compatibility note in both repositories.

## 1. Ownership boundaries

| Concern | Owner |
| --- | --- |
| Verification policy, statuses, proofs, attestations, revocations | Dr-Protocol |
| Signatures, hashing, canonical serialization, trust bundles | Dr-Protocol |
| Evidence commitment payloads (pre-broadcast) | Dr-Protocol |
| On-chain commitment state, `x/evidence` keeper, queries | Dr-Blockchain |
| Transaction signing, fees, broadcast, relayers | Dr-Blockchain (relayer tooling); Dr-Protocol only builds payloads |
| Validator set, governance, module authorization | Dr-Blockchain |

Dr-Protocol MUST remain fully usable with the adapter disabled
(`chaindrp.Config{Enabled: false}` is the default posture). Blockchain
anchoring is an additive verifiability layer, never a verification
prerequisite.

## 2. Interfaces used today (verified against Dr-Blockchain `main`)

### 2.1 CometBFT RPC (default `http://127.0.0.1:26657`)

- `GET /health` — liveness probe. `{}` on success.
- `GET /status` — node/chain status. Adapter reads `result.node_info.network`
  (chain ID), `result.sync_info.latest_block_height`,
  `result.sync_info.latest_block_hash`.

### 2.2 Evidence module gRPC-gateway REST (default `http://127.0.0.1:1317`)

- `GET /drp/evidence/{commitment_id}` — returns
  `{"record_json": "<base64 JSON>"}`; the decoded record carries
  `cid`, `content_hash`, `meta_hash`, `evidence_type`, `submitter`,
  and revocation state.
- `GET /drp/evidence/params` — module parameters.

### 2.3 Messages (proto `drp.evidence`)

- `MsgAnchorEvidence{submitter, cid, content_hash, metadata_hash, evidence_type}`
  — anchors an evidence commitment. **Raw evidence content is never part of
  the message.**
- `MsgRevokeEvidence{authority, commitment_id, reason}` — revokes a
  commitment; permitted for the original submitter or a governance-authorized
  address.

**Current chain status (2026-11, observed on `main`):** the Msg service is
wire-types only — *mutation handlers are disabled pending authorization
rules*. Therefore Dr-Protocol does not broadcast transactions and does not
fabricate anchor success.

## 3. Adapter behavior (Dr-Protocol side)

Implemented in `internal/chaindrp`:

1. **Read-only chain client** — `Health`, `Status`, `Commitment` with typed
   errors: `*TypedError{Transient}` (retryable network/5xx) vs permanent
   (4xx), plus `ErrDisabled` and `*NotSupportedError`.
2. **Bounded retries with linear backoff** for transient failures; permanent
   errors are never retried. `MaxRetries` defaults: 3 (testnet), 5 (mainnet).
3. **Commitment planning** — `BuildEvidenceCommitment` maps a protocol
   `Evidence` onto the exact `MsgAnchorEvidence` fields. The evidence CID must
   be present in `evidence.Metadata["cid"]`; content/metadata hashes are
   `sha256:`-prefixed digests. Validation mirrors the chain's
   `ValidateBasic` so invalid payloads fail before a relayer sees them.
4. **Duplicate-submission prevention** — `AnchorLedger` keys plans by the
   canonical evidence digest (idempotency key). Re-planning identical
   evidence returns the existing plan; `MarkAnchored` records the on-chain
   commitment ID after a relayer confirms the broadcast.
5. **Honest capability reporting** — `AnchorRequestsBlocked()` returns
   `*NotSupportedError` explaining that broadcast requires the chain's
   authorization rules. Callers surface this instead of a placeholder
   success.

## 4. Data mapping

| Dr-Protocol `Evidence` | Chain `MsgAnchorEvidence` |
| --- | --- |
| `Metadata["cid"]` | `cid` |
| `ContentHash` (normalized `sha256:<hex>`) | `content_hash` |
| `sha256(CanonicalJSON(Metadata))` | `metadata_hash` |
| `Type` | `evidence_type` |
| relayer account (bech32) | `submitter` |

Raw evidence stays off-chain: only these commitments are ever submitted.
Sensitive evidence MUST be encrypted or redacted before pinning to IPFS or
any content store; the protocol layer never sees raw content.

## 5. Status and revocation interplay

Dr-Protocol owns operational status (`VERIFIED`, `EXPIRED`, `REVOKED`, …) and
its lifecycle (`EffectiveStatus`, `Revocation`, proof `expiresAt`,
`renewedFrom`). When the chain revokes an evidence commitment
(`MsgRevokeEvidence`), Dr-Protocol treaters SHOULD re-evaluate proofs that
depend on that evidence and record a protocol-level `Revocation`. Chain
revocation and protocol revocation are distinct records linked by commitment
ID / evidence digest.

## 6. Evolution rules

1. New chain modules (`x/post`, `x/trust`, `x/rights`) integrate through new
   adapter files; existing types are not mutated in place.
2. When the chain enables Msg mutation handlers, the adapter adds a
   broadcaster **behind the same `Client` interface** and the ledger's
   `MarkAnchored` gains an automatic confirmation path. Planned-commitment
   semantics do not change.
3. Endpoint defaults are configuration, not constants of the protocol.
   `TestnetConfig` and `MainnetConfig` are presets; mainnet requires explicit
   endpoints until a mainnet exists.
4. Breaking changes to any field mapping require a contract minor version
   bump in both repositories in the same change window.

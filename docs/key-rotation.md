# DRP Key Rotation Procedure

Audience: node operators and verifier administrators.

Trust bundles (`trusted-keys.json`) are the trust anchors of the verification
network. They MUST be delivered out-of-band and protected by an independent
administrative process. This procedure rotates them without downtime or loss
of verification capability.

## Components

- **Trust bundle format** (`internal/trust`): version `1`, list of keys with
  `signerId`, `keyId` (SHA-256 fingerprint of the public key), `algorithm`
  (`Ed25519` or `ML-DSA-44`), `publicKey` (base64url), and optional
  `revoked`, `notBefore`, `notAfter`.
- **Hot reload**: `trust.Watcher` (library) and `drp-proof-verify --watch`
  (CLI) re-load the bundle when the file changes. A malformed or unsupported
  bundle is rejected and the previous bundle stays active.

## Rotation steps (overlap, never hard-cut)

1. **Generate the new key pair.** Keep the private key in a protected secret
   store (file permissions `0600` or a KMS). Never transmit it through the
   protocol.
2. **Add the new key to the bundle** with a `notBefore` timestamp slightly in
   the future, alongside the existing key. Distribute the updated bundle to
   all relying parties (watchers pick it up automatically).
3. **Cut over signing** to the new key at or after `notBefore`.
4. **Revoke the old key**: set `"revoked": true` on the old entry and
   redistribute. Keep the entry in the bundle for the audit trail.
5. **Optional expiry**: give keys `notAfter` values so stale deployments
   refuse to trust them, forcing periodic re-distribution.

Verification semantics during rotation:

- Proofs signed before revocation with a now-revoked key stop verifying
  immediately after the rotated bundle is loaded (`revoked` is absolute).
- Historical verification against an *older bundle snapshot* still works:
  revocation is evaluated against the bundle version a relying party holds,
  so archives of past bundles retain verifiability of the era they cover.
- During the overlap window, proofs from both keys verify, giving all
  participants time to upgrade.

## Node keys vs verifier keys

- **Node proof-signing keys** (Ed25519 default or ML-DSA-44 via
  `DRP_PQC_PUBLIC_KEY_FILE`/`DRP_PQC_PRIVATE_KEY_FILE`): rotate by
  provisioning the new key files and restarting the daemon; update trust
  bundles at step 2 before the restart.
- **Verifier keys** (`POST /drp/v1/verifiers` registry): deactivate the old
  verifier entry (`active: false`) or rotate its `publicKey` field only
  through the administrative boundary — the gateway has no self-service
  key mutation by design.

## Failure modes

- Malformed bundle on reload → previous bundle stays active, error is
  reported; fix the file and the watcher picks it up on the next poll.
- All keys revoked/expired → proofs fail verification (fail closed). Always
  add the replacement before revoking the last active key.

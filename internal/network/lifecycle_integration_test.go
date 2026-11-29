package network

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	drpcrypto "github.com/Decentralized-Rights-Protocol/Dr-Protocol/internal/crypto"
	"github.com/Decentralized-Rights-Protocol/Dr-Protocol/internal/protocol"
	"github.com/Decentralized-Rights-Protocol/Dr-Protocol/internal/store"
)

const lifecycleHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// TestVerificationLifecycle exercises the full protocol lifecycle end to end:
// registration, signed attestation, deterministic evaluation, signed proof,
// signed revocation, and historical as-of verification.
func TestVerificationLifecycle(t *testing.T) {
	server := New(store.New())

	// 1. Register an active verifier with a real Ed25519 key.
	verifierPub, verifierPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate verifier key: %v", err)
	}
	registerVerifier(t, server, Verifier{
		ID:        "elder-1",
		Name:      "Elder One",
		Active:    true,
		PublicKey: base64.RawURLEncoding.EncodeToString(verifierPub),
	})

	// 2. Submit a verification request.
	requestID := "lifecycle-1"
	request := map[string]any{
		"version": protocol.Version,
		"id":      requestID,
		"claim": map[string]any{
			"version": protocol.Version, "id": "claim-1", "subject": "subject-1",
			"type": "activity", "statement": "completed contribution X",
		},
		"evidence": []map[string]any{{
			"version": protocol.Version, "id": "evidence-1", "sourceId": "source-1",
			"type": "attestation", "contentHash": lifecycleHash,
		}},
		"policy": map[string]any{
			"version": protocol.Version, "id": "policy-1", "minVerifiers": 1, "minEvidence": 1,
		},
	}
	code, body := doJSON(t, server, http.MethodPost, "/drp/v1/verify", request)
	if code != http.StatusAccepted {
		t.Fatalf("verify returned %d: %s", code, body)
	}
	var verifyResponse struct {
		Result protocol.VerificationResult `json:"result"`
		Proof  protocol.Proof              `json:"proof"`
	}
	if err := json.Unmarshal([]byte(body), &verifyResponse); err != nil {
		t.Fatalf("decode verify response: %v", err)
	}
	if verifyResponse.Result.Status != protocol.StatusInsufficientEvidence {
		t.Fatalf("expected INSUFFICIENT_EVIDENCE before attestations, got %s", verifyResponse.Result.Status)
	}
	if len(verifyResponse.Result.Reasons) == 0 {
		t.Fatal("expected explainable reasons on the result")
	}

	// 2b. Replay protection: identical resubmission is idempotent; conflicting
	// content with the same request ID is rejected.
	code, body = doJSON(t, server, http.MethodPost, "/drp/v1/verify", request)
	if code != http.StatusOK {
		t.Fatalf("idempotent replay returned %d: %s", code, body)
	}
	var replayResponse struct {
		Replayed bool           `json:"replayed"`
		Proof    protocol.Proof `json:"proof"`
	}
	if err := json.Unmarshal([]byte(body), &replayResponse); err != nil {
		t.Fatalf("decode replay response: %v", err)
	}
	if !replayResponse.Replayed || replayResponse.Proof.ID != requestID+":proof" {
		t.Fatalf("expected replayed original proof, got %+v", replayResponse)
	}
	conflicting := deepCopyMap(request)
	conflicting["claim"].(map[string]any)["statement"] = "tampered statement"
	code, _ = doJSON(t, server, http.MethodPost, "/drp/v1/verify", conflicting)
	if code != http.StatusConflict {
		t.Fatalf("conflicting request must be rejected with 409, got %d", code)
	}

	// 3. Submit a signed attestation from the registered verifier.
	attestation := protocol.Attestation{
		Version: protocol.Version, ID: "att-1", VerifierID: "elder-1", ClaimID: "claim-1",
		Decision: protocol.StatusVerified, CreatedAt: time.Now().UTC(),
	}
	payload, err := json.Marshal(attestation)
	if err != nil {
		t.Fatalf("marshal attestation: %v", err)
	}
	attestation.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(verifierPriv, payload))
	code, body = doJSON(t, server, http.MethodPost, "/drp/v1/attestations", attestation)
	if code != http.StatusCreated {
		t.Fatalf("attestation returned %d: %s", code, body)
	}

	// 3b. Attestation replay protection: identical resubmission is idempotent,
	// same ID with different content is rejected.
	code, _ = doJSON(t, server, http.MethodPost, "/drp/v1/attestations", attestation)
	if code != http.StatusOK {
		t.Fatalf("identical attestation resubmission must be idempotent, got %d", code)
	}
	tampered := attestation
	tampered.Decision = protocol.StatusDisputed
	tampered.Signature = ""
	tamperedPayload, _ := json.Marshal(tampered)
	tampered.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(verifierPriv, tamperedPayload))
	code, _ = doJSON(t, server, http.MethodPost, "/drp/v1/attestations", tampered)
	if code != http.StatusConflict {
		t.Fatalf("attestation ID reuse with different content must be rejected, got %d", code)
	}

	// 4. Verify again with a fresh request: quorum now met with an explainable
	// reason and a signed proof.
	request["id"] = requestID + "-2"
	code, body = doJSON(t, server, http.MethodPost, "/drp/v1/verify", request)
	if code != http.StatusAccepted {
		t.Fatalf("re-verify returned %d: %s", code, body)
	}
	if err := json.Unmarshal([]byte(body), &verifyResponse); err != nil {
		t.Fatalf("decode re-verify response: %v", err)
	}
	if verifyResponse.Result.Status != protocol.StatusVerified {
		t.Fatalf("expected VERIFIED, got %s (%v)", verifyResponse.Result.Status, verifyResponse.Result.Reasons)
	}
	proof := verifyResponse.Proof
	if !drpcrypto.VerifyProof(proof, server.Signer.PublicKeyString()) {
		t.Fatal("proof signature must verify with the node public key")
	}

	// 5. Revocation by an unauthorized signature must be rejected.
	revoke := protocol.Revocation{
		Version: protocol.Version, ID: "rev-fake", TargetType: protocol.RevocationTargetProof,
		TargetID: proof.ID, IssuerID: "elder-1", Reason: "forged", CreatedAt: time.Now().UTC(),
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(verifierPriv, []byte("forgery"))),
	}
	code, _ = doJSON(t, server, http.MethodPost, "/drp/v1/revocations", revoke)
	if code != http.StatusUnauthorized {
		t.Fatalf("forged revocation must be rejected, got %d", code)
	}

	// 6. A properly signed revocation changes the effective status.
	revoke.ID = "rev-1"
	revoke.Reason = "evidence withdrawn by source"
	revokeBody, err := protocol.RevocationSigningBytes(revoke)
	if err != nil {
		t.Fatalf("revocation signing bytes: %v", err)
	}
	revoke.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(verifierPriv, revokeBody))
	code, _ = doJSON(t, server, http.MethodPost, "/drp/v1/revocations", revoke)
	if code != http.StatusCreated {
		t.Fatalf("signed revocation returned %d", code)
	}

	// 7. Historical verification: the proof was VERIFIED before the revocation
	// and is REVOKED afterwards. History is not rewritten.
	beforeRevocation := revoke.CreatedAt.Add(-time.Minute).Format(time.RFC3339)
	code, body = doJSON(t, server, http.MethodGet, "/drp/v1/proofs/"+proof.ID+"/verify?asOf="+beforeRevocation, nil)
	if code != http.StatusOK {
		t.Fatalf("historical verify returned %d: %s", code, body)
	}
	var verifyStatus struct {
		EffectiveStatus protocol.Status `json:"effectiveStatus"`
		StatusReason    string          `json:"statusReason"`
	}
	if err := json.Unmarshal([]byte(body), &verifyStatus); err != nil {
		t.Fatalf("decode verify status: %v", err)
	}
	if verifyStatus.EffectiveStatus != protocol.StatusVerified {
		t.Fatalf("as-of before revocation must stay VERIFIED, got %s", verifyStatus.EffectiveStatus)
	}

	code, body = doJSON(t, server, http.MethodGet, "/drp/v1/proofs/"+proof.ID+"/verify", nil)
	if code != http.StatusOK {
		t.Fatalf("current verify returned %d: %s", code, body)
	}
	if err := json.Unmarshal([]byte(body), &verifyStatus); err != nil {
		t.Fatalf("decode current verify status: %v", err)
	}
	if verifyStatus.EffectiveStatus != protocol.StatusRevoked {
		t.Fatalf("current status must be REVOKED, got %s", verifyStatus.EffectiveStatus)
	}
	if !strings.Contains(verifyStatus.StatusReason, "evidence withdrawn by source") {
		t.Fatalf("revocation reason missing: %q", verifyStatus.StatusReason)
	}
}

// deepCopyMap clones a JSON-style map for mutation in tests.
func deepCopyMap(m map[string]any) map[string]any {
	raw, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out
}

// TestProofRenewal covers the M2 renewal flow: renewal re-verifies the stored
// request against current attestations, refuses revoked proofs, and preserves
// signature validity.
func TestProofRenewal(t *testing.T) {
	server := New(store.New())
	verifierPub, verifierPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate verifier key: %v", err)
	}
	registerVerifier(t, server, Verifier{ID: "elder-1", Active: true, PublicKey: base64.RawURLEncoding.EncodeToString(verifierPub)})

	request := map[string]any{
		"version": protocol.Version, "id": "r1",
		"claim":    map[string]any{"version": protocol.Version, "id": "c1", "subject": "s", "type": "status", "statement": "holds status S"},
		"evidence": []map[string]any{{"version": protocol.Version, "id": "e1", "sourceId": "src", "type": "attestation", "contentHash": lifecycleHash}},
		"policy":   map[string]any{"version": protocol.Version, "id": "p1", "minVerifiers": 1, "minEvidence": 1},
	}
	code, _ := doJSON(t, server, http.MethodPost, "/drp/v1/verify", request)
	if code != http.StatusAccepted {
		t.Fatalf("initial verify returned %d", code)
	}

	// Renewal before any attestation must require re-verification.
	code, body := doJSON(t, server, http.MethodPost, "/drp/v1/proofs/r1:proof/renew", map[string]any{"expiresAt": time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)})
	if code != http.StatusConflict {
		t.Fatalf("renewal without verification must be rejected, got %d: %s", code, body)
	}

	// Submit an attestation, then renewal succeeds with re-verification.
	attestation := protocol.Attestation{
		Version: protocol.Version, ID: "att-r1", VerifierID: "elder-1", ClaimID: "c1",
		Decision: protocol.StatusVerified, CreatedAt: time.Now().UTC(),
	}
	payload, _ := json.Marshal(attestation)
	attestation.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(verifierPriv, payload))
	if code, body := doJSON(t, server, http.MethodPost, "/drp/v1/attestations", attestation); code != http.StatusCreated {
		t.Fatalf("attestation returned %d: %s", code, body)
	}
	code, body = doJSON(t, server, http.MethodPost, "/drp/v1/proofs/r1:proof/renew", map[string]any{"expiresAt": time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)})
	if code != http.StatusCreated {
		t.Fatalf("renewal returned %d: %s", code, body)
	}
	var renewal struct {
		Proof protocol.Proof `json:"proof"`
	}
	if err := json.Unmarshal([]byte(body), &renewal); err != nil {
		t.Fatalf("decode renewal: %v", err)
	}
	if renewal.Proof.RenewedFrom != "r1:proof" {
		t.Fatalf("renewedFrom mismatch: %q", renewal.Proof.RenewedFrom)
	}
	if renewal.Proof.ExpiresAt == nil || !renewal.Proof.ExpiresAt.After(time.Now()) {
		t.Fatalf("renewed proof must have a future expiry: %v", renewal.Proof.ExpiresAt)
	}
	if !drpcrypto.VerifyProof(renewal.Proof, server.Signer.PublicKeyString()) {
		t.Fatal("renewed proof signature must verify")
	}

	// Revoked proofs are never renewable.
	revocation := protocol.Revocation{
		Version: protocol.Version, ID: "rev-r1", TargetType: protocol.RevocationTargetProof,
		TargetID: renewal.Proof.ID, IssuerID: "elder-1", Reason: "compromise", CreatedAt: time.Now().UTC(),
	}
	revBody, _ := protocol.RevocationSigningBytes(revocation)
	revocation.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(verifierPriv, revBody))
	if code, _ := doJSON(t, server, http.MethodPost, "/drp/v1/revocations", revocation); code != http.StatusCreated {
		t.Fatalf("revocation returned %d", code)
	}
	code, body = doJSON(t, server, http.MethodPost, "/drp/v1/proofs/"+renewal.Proof.ID+"/renew", nil)
	if code != http.StatusConflict {
		t.Fatalf("revoked proof renewal must be rejected, got %d: %s", code, body)
	}
}

// TestProofExpiration verifies that an expired status proof resolves to
// EXPIRED while remaining VERIFIED in its validity window (PoST renewal).
func TestProofExpiration(t *testing.T) {
	server := New(store.New())
	expiry := time.Now().UTC().Add(time.Hour)
	proof := protocol.Proof{
		Version: protocol.Version, ID: "proof-exp", ClaimDigest: "cd", PolicyDigest: "pd",
		Result:    protocol.VerificationResult{Version: protocol.Version, ID: "r", ClaimID: "c", Status: protocol.StatusVerified},
		ExpiresAt: &expiry, CreatedAt: time.Now().UTC(),
	}
	server.Store.PutProof(proof)

	status, reason := server.effectiveStatus(proof, time.Now().UTC())
	if status != protocol.StatusVerified || reason != "" {
		t.Fatalf("valid window: %s %q", status, reason)
	}
	status, reason = server.effectiveStatus(proof, expiry.Add(time.Minute))
	if status != protocol.StatusExpired || reason == "" {
		t.Fatalf("after expiry: %s %q", status, reason)
	}
}

func registerVerifier(t *testing.T, server *Server, verifier Verifier) {
	t.Helper()
	code, body := doJSON(t, server, http.MethodPost, "/drp/v1/verifiers", verifier)
	if code != http.StatusCreated {
		t.Fatalf("verifier registration returned %d: %s", code, body)
	}
}

func doJSON(t *testing.T, server *Server, method, path string, payload any) (int, string) {
	t.Helper()
	var reader *strings.Reader
	if payload == nil {
		reader = strings.NewReader("")
	} else {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		reader = strings.NewReader(string(raw))
	}
	req := httptest.NewRequest(method, path, reader)
	rec := httptest.NewRecorder()
	NewReplicationHandler(server).ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

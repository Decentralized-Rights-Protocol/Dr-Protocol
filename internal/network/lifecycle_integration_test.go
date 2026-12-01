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

	// 4. Re-verify: quorum now met with an explainable reason and a signed proof.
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

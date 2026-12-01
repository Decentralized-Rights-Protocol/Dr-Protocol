package verification

import (
	"strings"
	"testing"

	"github.com/Decentralized-Rights-Protocol/Dr-Protocol/internal/protocol"
)

const reasonsTestHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func reasonsRequest() protocol.VerificationRequest {
	return protocol.VerificationRequest{
		ID:       "r1",
		Claim:    protocol.Claim{ID: "c1", Subject: "s", Type: "t", Statement: "x"},
		Evidence: []protocol.Evidence{{ID: "e1", SourceID: "src", Type: "attestation", ContentHash: reasonsTestHash}},
		Policy:   protocol.VerificationPolicy{MinVerifiers: 2, MinEvidence: 1},
	}
}

func TestEngineExplainsQuorum(t *testing.T) {
	result := Engine{}.EvaluateAt(reasonsRequest(), []protocol.Attestation{
		{ID: "a1", VerifierID: "elder-2", ClaimID: "c1", Decision: protocol.StatusVerified},
		{ID: "a2", VerifierID: "elder-1", ClaimID: "c1", Decision: protocol.StatusVerified},
	})
	if result.Status != protocol.StatusVerified {
		t.Fatalf("expected VERIFIED, got %s", result.Status)
	}
	joined := strings.Join(result.Reasons, "; ")
	if !strings.Contains(joined, "quorum met: 2 of 2") {
		t.Fatalf("missing quorum reason: %v", result.Reasons)
	}
	if !strings.Contains(joined, "verified by: [elder-1 elder-2]") {
		t.Fatalf("missing verifier attribution: %v", result.Reasons)
	}
}

func TestEngineExplainsDisputesAndInsufficiency(t *testing.T) {
	result := Engine{}.EvaluateAt(reasonsRequest(), []protocol.Attestation{
		{ID: "a1", VerifierID: "elder-1", ClaimID: "c1", Decision: protocol.StatusDisputed},
	})
	if result.Status != protocol.StatusDisputed {
		t.Fatalf("expected DISPUTED, got %s", result.Status)
	}
	if len(result.Reasons) == 0 || !strings.Contains(result.Reasons[0], "disputed") {
		t.Fatalf("missing dispute reason: %v", result.Reasons)
	}

	insufficient := reasonsRequest()
	insufficient.Policy.MinVerifiers = 3
	result = Engine{}.EvaluateAt(insufficient, []protocol.Attestation{
		{ID: "a1", VerifierID: "elder-1", ClaimID: "c1", Decision: protocol.StatusVerified},
	})
	if result.Status != protocol.StatusPartiallyVerified {
		t.Fatalf("expected PARTIALLY_VERIFIED, got %s", result.Status)
	}
	if !strings.Contains(strings.Join(result.Reasons, "; "), "partial verification: 1 supporting") {
		t.Fatalf("missing partial reason: %v", result.Reasons)
	}
}

func TestEngineExcludesInvalidAttestationsWithReason(t *testing.T) {
	engine := Engine{VerifyAttestation: func(a protocol.Attestation) error {
		if a.VerifierID == "rogue" {
			return errRogueVerifier
		}
		return nil
	}}
	result := engine.EvaluateAt(reasonsRequest(), []protocol.Attestation{
		{ID: "a1", VerifierID: "elder-1", ClaimID: "c1", Decision: protocol.StatusVerified},
		{ID: "a2", VerifierID: "rogue", ClaimID: "c1", Decision: protocol.StatusVerified},
		{ID: "a3", VerifierID: "elder-2", ClaimID: "c1", Decision: protocol.StatusVerified},
	})
	if result.Status != protocol.StatusVerified {
		t.Fatalf("expected VERIFIED from the two valid attestations, got %s", result.Status)
	}
	joined := strings.Join(result.Reasons, "; ")
	if !strings.Contains(joined, "rogue excluded") {
		t.Fatalf("missing exclusion reason: %v", result.Reasons)
	}
	if len(result.Attestations) != 2 {
		t.Fatalf("invalid attestation leaked into result: %d", len(result.Attestations))
	}
}

var errRogueVerifier = &rogueError{}

type rogueError struct{}

func (*rogueError) Error() string { return "rogue excluded" }

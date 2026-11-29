package store

import (
	"testing"
	"time"

	"github.com/Decentralized-Rights-Protocol/Dr-Protocol/internal/protocol"
)

const durableHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func TestDurableStorePersistsAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenDurable(dir)
	if err != nil {
		t.Fatalf("OpenDurable: %v", err)
	}

	request := protocol.VerificationRequest{
		Version:  protocol.Version,
		ID:       "r1",
		Claim:    protocol.Claim{Version: protocol.Version, ID: "c1", Subject: "s", Type: "t", Statement: "x"},
		Policy:   protocol.VerificationPolicy{Version: protocol.Version, ID: "p1", MinVerifiers: 1, MinEvidence: 1},
		Evidence: []protocol.Evidence{{Version: protocol.Version, ID: "e1", SourceID: "src", Type: "attestation", ContentHash: durableHash}},
	}
	s.PutRequest(request)
	proof := protocol.Proof{Version: protocol.Version, ID: "r1:proof", ClaimDigest: "cd", PolicyDigest: "pd", CreatedAt: time.Now().UTC()}
	s.PutProof(proof)
	attestation := protocol.Attestation{Version: protocol.Version, ID: "a1", VerifierID: "v1", ClaimID: "c1", Decision: protocol.StatusVerified, CreatedAt: time.Now().UTC()}
	s.PutAttestation(attestation)
	revocation := protocol.Revocation{Version: protocol.Version, ID: "rev-1", TargetType: protocol.RevocationTargetProof, TargetID: "r1:proof", IssuerID: "v1", CreatedAt: time.Now().UTC(), Signature: "sig"}
	s.PutRevocation(revocation)

	// Round-trip within the open store.
	if got, ok := s.GetRequest("r1"); !ok || got.Claim.ID != "c1" {
		t.Fatalf("request round-trip: %+v ok=%v", got, ok)
	}
	if got, ok := s.GetAttestation("a1"); !ok || got.VerifierID != "v1" {
		t.Fatalf("attestation round-trip: %+v ok=%v", got, ok)
	}
	if got := s.GetAttestations("c1"); len(got) != 1 || got[0].ID != "a1" {
		t.Fatalf("attestation claim index: %+v", got)
	}
	if got, ok := s.GetRevocation("r1:proof"); !ok || got.ID != "rev-1" {
		t.Fatalf("revocation round-trip: %+v ok=%v", got, ok)
	}
	if _, ok := s.GetAttestation("missing"); ok {
		t.Fatal("missing attestation must not be found")
	}

	// Reopen from disk: all records survive.
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	reopened, err := OpenDurable(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()
	if got, ok := reopened.GetProof("r1:proof"); !ok || got.ID != "r1:proof" {
		t.Fatalf("proof after reopen: %+v ok=%v", got, ok)
	}
	if got := reopened.GetAttestations("c1"); len(got) != 1 {
		t.Fatalf("attestation index after reopen: %+v", got)
	}
	if _, ok := reopened.GetRevocation("r1:proof"); !ok {
		t.Fatalf("revocation after reopen: ok=%v", ok)
	}
}

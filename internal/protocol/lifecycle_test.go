package protocol

import (
	"testing"
	"time"
)

var lifecycleHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func TestEffectiveStatusNeverRewritesHistory(t *testing.T) {
	base := StatusVerified
	expires := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	before := expires.Add(-time.Hour)
	after := expires.Add(time.Hour)

	status, reason := EffectiveStatus(base, &expires, nil, before)
	if status != StatusVerified || reason != "" {
		t.Fatalf("before expiry: %s %q", status, reason)
	}
	status, reason = EffectiveStatus(base, &expires, nil, after)
	if status != StatusExpired || reason == "" {
		t.Fatalf("after expiry: %s %q", status, reason)
	}
}

func TestEffectiveStatusRevocationTakesPrecedence(t *testing.T) {
	expires := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	revokedAt := time.Date(2029, 6, 1, 0, 0, 0, 0, time.UTC)
	revocation := &Revocation{ID: "rev-1", TargetType: RevocationTargetProof, TargetID: "p1", IssuerID: "issuer-1", Reason: "evidence withdrawn", CreatedAt: revokedAt}

	status, reason := EffectiveStatus(StatusVerified, &expires, revocation, revokedAt.Add(time.Hour))
	if status != StatusRevoked || reason == "" {
		t.Fatalf("revoked: %s %q", status, reason)
	}
	if status == StatusExpired && expires.Before(revokedAt) {
		t.Fatal("revocation must take precedence over expiration")
	}
}

func TestEffectiveStatusRevocationIsNotRetroactiveBeforeItsTime(t *testing.T) {
	revokedAt := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	revocation := &Revocation{ID: "rev-1", TargetType: RevocationTargetProof, TargetID: "p1", IssuerID: "issuer-1", CreatedAt: revokedAt}

	status, _ := EffectiveStatus(StatusVerified, nil, revocation, revokedAt.Add(-time.Minute))
	if status != StatusVerified {
		t.Fatalf("verification before revocation time must stay VERIFIED, got %s", status)
	}
}

func TestEffectiveStatusPermanentRevocationWithoutExpiry(t *testing.T) {
	revokedAt := time.Now().UTC().Add(-time.Hour)
	revocation := &Revocation{ID: "rev-1", TargetType: RevocationTargetProof, TargetID: "p1", IssuerID: "issuer-1", CreatedAt: revokedAt}
	status, _ := EffectiveStatus(StatusVerified, nil, revocation, time.Now().UTC())
	if status != StatusRevoked {
		t.Fatalf("expected REVOKED, got %s", status)
	}
}

func TestRevocationValidateAndSigningBytes(t *testing.T) {
	valid := Revocation{Version: Version, ID: "rev-1", TargetType: RevocationTargetProof, TargetID: "proof-1", IssuerID: "issuer-1", Signature: "c2ln"}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid revocation rejected: %v", err)
	}
	unsigned := valid
	unsigned.Signature = ""
	if err := unsigned.Validate(); err == nil {
		t.Fatal("unsigned revocation must be rejected")
	}
	badTarget := valid
	badTarget.TargetType = "person"
	if err := badTarget.Validate(); err == nil {
		t.Fatal("revocations must only target protocol objects, never persons")
	}

	signed, err := RevocationSigningBytes(valid)
	if err != nil {
		t.Fatalf("signing bytes: %v", err)
	}
	unsignedBytes, err := RevocationSigningBytes(unsigned)
	if err != nil {
		t.Fatalf("signing bytes: %v", err)
	}
	if string(signed) != string(unsignedBytes) {
		t.Fatal("signature field must not affect signing bytes")
	}
}

func TestEvidenceValidation(t *testing.T) {
	valid := Evidence{ID: "e1", SourceID: "s1", Type: "log", ContentHash: lifecycleHash}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid evidence rejected: %v", err)
	}
	prefixed := valid
	prefixed.ContentHash = "sha256:" + lifecycleHash
	if err := prefixed.Validate(); err != nil {
		t.Fatalf("prefixed digest rejected: %v", err)
	}

	cases := map[string]Evidence{
		"missing id":     {ID: "", SourceID: "s", Type: "t", ContentHash: lifecycleHash},
		"missing source": {ID: "e", SourceID: "", Type: "t", ContentHash: lifecycleHash},
		"missing type":   {ID: "e", SourceID: "s", Type: "", ContentHash: lifecycleHash},
		"garbage hash":   {ID: "e", SourceID: "s", Type: "t", ContentHash: "abc"},
		"uppercase hash": {ID: "e", SourceID: "s", Type: "t", ContentHash: "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"},
		"truncated hash": {ID: "e", SourceID: "s", Type: "t", ContentHash: "e3b0c442"},
	}
	for name, ev := range cases {
		if err := ev.Validate(); err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
}

func TestRequestValidationRejectsInvalidEvidence(t *testing.T) {
	req := VerificationRequest{
		ID:       "r1",
		Claim:    Claim{ID: "c1", Subject: "s", Type: "t", Statement: "x"},
		Policy:   VerificationPolicy{MinVerifiers: 1, MinEvidence: 1},
		Evidence: []Evidence{{ID: "e1", SourceID: "s", Type: "t", ContentHash: "not-a-hash"}},
	}
	if err := req.Validate(); err == nil {
		t.Fatal("request with invalid evidence content hash must be rejected")
	}
}

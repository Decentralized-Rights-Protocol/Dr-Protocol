package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const Version = "0.1"

type Status string

const (
	StatusVerified             Status = "VERIFIED"
	StatusPartiallyVerified    Status = "PARTIALLY_VERIFIED"
	StatusInsufficientEvidence Status = "INSUFFICIENT_EVIDENCE"
	StatusDisputed             Status = "DISPUTED"
	StatusRevoked              Status = "REVOKED"
	StatusExpired              Status = "EXPIRED"
	StatusFailed               Status = "FAILED"
)

type Identity struct {
	Version   string    `json:"version"`
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	PublicKey string    `json:"publicKey"`
	CreatedAt time.Time `json:"createdAt"`
}

type Claim struct {
	Version   string    `json:"version"`
	ID        string    `json:"id"`
	Subject   string    `json:"subject"`
	Type      string    `json:"type"`
	Statement string    `json:"statement"`
	CreatedAt time.Time `json:"createdAt"`
}

type Evidence struct {
	Version     string            `json:"version"`
	ID          string            `json:"id"`
	SourceID    string            `json:"sourceId"`
	Type        string            `json:"type"`
	ContentHash string            `json:"contentHash"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	CreatedAt   time.Time         `json:"createdAt"`
}

// Validate enforces the evidence integrity contract: an evidence reference
// MUST carry a SHA-256 content hash (64 lowercase hex characters, optionally
// prefixed with "sha256:"), a stable identifier, a source identifier, and a
// type. Raw evidence content never enters the protocol; only this commitment
// does.
func (e Evidence) Validate() error {
	if e.ID == "" || e.SourceID == "" || e.Type == "" {
		return errors.New("evidence requires id, sourceId and type")
	}
	return ValidateContentHash(e.ContentHash)
}

// Digest returns the canonical content digest of the evidence reference itself.
func (e Evidence) Digest() (string, error) { return CanonicalDigest(e) }

var sha256HexLen = 64

// ValidateContentHash accepts "sha256:"-prefixed or bare SHA-256 hex digests.
func ValidateContentHash(hash string) error {
	normalized := strings.TrimPrefix(hash, "sha256:")
	if len(normalized) != sha256HexLen {
		return errors.New("contentHash must be a SHA-256 digest (64 hex characters, optionally prefixed with sha256:")
	}
	for _, c := range normalized {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return errors.New("contentHash must be a lowercase hexadecimal SHA-256 digest")
		}
	}
	return nil
}

type VerificationPolicy struct {
	Version              string   `json:"version"`
	ID                   string   `json:"id"`
	MinVerifiers         int      `json:"minVerifiers"`
	MinEvidence          int      `json:"minEvidence"`
	AllowedEvidenceTypes []string `json:"allowedEvidenceTypes,omitempty"`
}

type VerificationRequest struct {
	Version   string             `json:"version"`
	ID        string             `json:"id"`
	Claim     Claim              `json:"claim"`
	Evidence  []Evidence         `json:"evidence"`
	Policy    VerificationPolicy `json:"policy"`
	CreatedAt time.Time          `json:"createdAt"`
}
type Attestation struct {
	Version            string    `json:"version"`
	ID                 string    `json:"id"`
	VerifierID         string    `json:"verifierId"`
	SignatureAlgorithm string    `json:"signatureAlgorithm,omitempty"`
	ClaimID            string    `json:"claimId"`
	Decision           Status    `json:"decision"`
	Reason             string    `json:"reason,omitempty"`
	Signature          string    `json:"signature"`
	CreatedAt          time.Time `json:"createdAt"`
}

type VerificationResult struct {
	Version       string        `json:"version"`
	ID            string        `json:"id"`
	ClaimID       string        `json:"claimId"`
	Status        Status        `json:"status"`
	VerifierCount int           `json:"verifierCount"`
	EvidenceCount int           `json:"evidenceCount"`
	Attestations  []Attestation `json:"attestations"`
	// Reasons explains, deterministically, why the status was reached. Reasons
	// are produced only by the rule-based engine; AI systems may add advisory
	// commentary through a separate field or channel and never change Status.
	Reasons   []string  `json:"reasons,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
}

type Proof struct {
	Version            string             `json:"version"`
	SignatureAlgorithm string             `json:"signatureAlgorithm,omitempty"`
	SignerID           string             `json:"signerId,omitempty"`
	SignerKeyID        string             `json:"signerKeyId,omitempty"`
	ID                 string             `json:"id"`
	ClaimDigest        string             `json:"claimDigest"`
	PolicyDigest       string             `json:"policyDigest"`
	EvidenceDigests    []string           `json:"evidenceDigests"`
	Result             VerificationResult `json:"result"`
	Signature          string             `json:"signature"`
	CreatedAt          time.Time          `json:"createdAt"`
	// ExpiresAt bounds the validity of a status claim (PoST). A nil value
	// means the proof never expires; revocation still applies.
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	// RenewedFrom links a renewed proof to the proof it supersedes, so a
	// status can be renewed without erasing history.
	RenewedFrom string `json:"renewedFrom,omitempty"`
}

type Challenge struct {
	Version      string    `json:"version"`
	ID           string    `json:"id"`
	ClaimID      string    `json:"claimId"`
	ChallengerID string    `json:"challengerId"`
	Reason       string    `json:"reason"`
	CreatedAt    time.Time `json:"createdAt"`
}

// Revocation is a signed statement that a previously issued protocol object
// (a proof, claim, or verification result) must no longer be relied upon.
// Revocation is permanent and historical: a revocation effective at time T
// does not retroactively invalidate verification performed before T.
type Revocation struct {
	Version            string    `json:"version"`
	ID                 string    `json:"id"`
	TargetType         string    `json:"targetType"`
	TargetID           string    `json:"targetId"`
	IssuerID           string    `json:"issuerId"`
	SignatureAlgorithm string    `json:"signatureAlgorithm,omitempty"`
	Reason             string    `json:"reason,omitempty"`
	Signature          string    `json:"signature"`
	CreatedAt          time.Time `json:"createdAt"`
}

const (
	RevocationTargetProof = "proof"
	RevocationTargetClaim = "claim"
)

func (r Revocation) Validate() error {
	if r.ID == "" || r.TargetID == "" || r.IssuerID == "" {
		return errors.New("revocation requires id, targetId and issuerId")
	}
	if r.TargetType != RevocationTargetProof && r.TargetType != RevocationTargetClaim {
		return fmt.Errorf("unsupported revocation targetType %q", r.TargetType)
	}
	if r.Signature == "" {
		return errors.New("revocation must be signed")
	}
	return nil
}

// RevocationSigningBytes returns the exact versioned JSON envelope that is
// signed for a revocation. The signature field is cleared so the payload is
// stable before and after signing.
func RevocationSigningBytes(r Revocation) ([]byte, error) {
	r.Signature = ""
	return json.Marshal(r)
}

// EffectiveStatus resolves the operational status of a verification outcome at
// a point in time. Revocation takes precedence over expiration because it is a
// deliberate issuer action; both are evaluated against `now` so verification
// remains historical: an expired or revoked status never rewrites what was
// true when the result was issued.
func EffectiveStatus(base Status, expiresAt *time.Time, revocation *Revocation, now time.Time) (Status, string) {
	if revocation != nil && !now.Before(revocation.CreatedAt) {
		reason := revocation.Reason
		if reason == "" {
			reason = "no reason provided"
		}
		return StatusRevoked, fmt.Sprintf("revoked by issuer %s at %s: %s", revocation.IssuerID, revocation.CreatedAt.UTC().Format(time.RFC3339), reason)
	}
	if expiresAt != nil && now.After(*expiresAt) {
		return StatusExpired, fmt.Sprintf("status expired at %s; renewal requires a new signed proof", expiresAt.UTC().Format(time.RFC3339))
	}
	return base, ""
}

func CanonicalDigest(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

func (c Claim) Validate() error {
	if c.ID == "" || c.Subject == "" || c.Type == "" || c.Statement == "" {
		return errors.New("claim requires id, subject, type and statement")
	}
	return nil
}

func (p VerificationPolicy) Validate() error {
	if p.MinVerifiers < 1 {
		return errors.New("minVerifiers must be >= 1")
	}
	if p.MinEvidence < 1 {
		return errors.New("minEvidence must be >= 1")
	}
	return nil
}

func (r VerificationRequest) Validate() error {
	if err := r.Claim.Validate(); err != nil {
		return err
	}
	if err := r.Policy.Validate(); err != nil {
		return err
	}
	if len(r.Evidence) < r.Policy.MinEvidence {
		return errors.New("insufficient evidence")
	}
	for i, e := range r.Evidence {
		if err := e.Validate(); err != nil {
			return fmt.Errorf("evidence[%d]: %w", i, err)
		}
	}
	return nil
}

// ProofSigningBytes returns the exact versioned JSON envelope that is signed.
// Signature is cleared so the payload is stable before and after signing.
// The Go JSON encoding is currently the protocol's serialization contract;
// cross-language implementations need a separately specified canonical format.
func ProofSigningBytes(p Proof) ([]byte, error) {
	p.Signature = ""
	return json.Marshal(p)
}

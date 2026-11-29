// Package verification implements DRP's deterministic verification engine.
//
// The engine is a rule-based pipeline: it validates requests, checks
// attestation signatures when a verifier is configured, enforces the declared
// policy, and produces a status with explainable reasons. It never consults
// AI systems and never ranks persons; AI output may only enter as ordinary
// evidence or as advisory commentary outside of Status.
package verification

import (
	"fmt"
	"sort"

	"github.com/Decentralized-Rights-Protocol/Dr-Protocol/internal/protocol"
)

// AttestationVerifier returns nil when an attestation is cryptographically and
// procedurally acceptable, or a descriptive error explaining rejection. It
// keeps signature verification inside the pipeline instead of trusting the
// gateway to have filtered attestations beforehand.
type AttestationVerifier func(a protocol.Attestation) error

// Engine is the deterministic verification pipeline.
type Engine struct {
	// VerifyAttestation, when non-nil, is applied to every attestation before
	// it may influence the outcome. Invalid attestations are excluded and the
	// rejection reason is reported in the result.
	VerifyAttestation AttestationVerifier
}

// Evaluate is retained for backward compatibility and runs the pipeline
// without attestation signature checks.
func (e Engine) Evaluate(req protocol.VerificationRequest, attestations []protocol.Attestation) protocol.VerificationResult {
	return e.EvaluateAt(req, attestations)
}

// EvaluateAt runs the pipeline. The stages are: schema validation,
// attestation verification, evidence sufficiency, dispute detection, and
// quorum evaluation. Every stage records an explainable reason on the result.
func (e Engine) EvaluateAt(req protocol.VerificationRequest, attestations []protocol.Attestation) protocol.VerificationResult {
	reasons := []string{}
	accept := func(a protocol.Attestation) bool {
		if e.VerifyAttestation == nil {
			return true
		}
		if err := e.VerifyAttestation(a); err != nil {
			reasons = append(reasons, fmt.Sprintf("attestation %s from verifier %s excluded: %v", a.ID, a.VerifierID, err))
			return false
		}
		return true
	}

	if err := req.Validate(); err != nil {
		return e.result(req, attestations, protocol.StatusFailed, append(reasons, fmt.Sprintf("schema validation failed: %v", err)))
	}

	valid := make([]protocol.Attestation, 0, len(attestations))
	for _, a := range attestations {
		if accept(a) {
			valid = append(valid, a)
		}
	}

	seen := map[string]bool{}
	verified, disputed := 0, 0
	verifiedBy := []string{}
	for _, a := range valid {
		if seen[a.VerifierID] {
			reasons = append(reasons, fmt.Sprintf("duplicate attestation from verifier %s ignored", a.VerifierID))
			continue
		}
		seen[a.VerifierID] = true
		switch a.Decision {
		case protocol.StatusVerified:
			verified++
			verifiedBy = append(verifiedBy, a.VerifierID)
		case protocol.StatusDisputed, protocol.StatusFailed:
			disputed++
		default:
			reasons = append(reasons, fmt.Sprintf("attestation %s from verifier %s has non-supporting decision %q", a.ID, a.VerifierID, a.Decision))
		}
	}
	sort.Strings(verifiedBy)

	if len(req.Evidence) < req.Policy.MinEvidence {
		reasons = append(reasons, fmt.Sprintf("insufficient evidence: %d provided, policy requires %d", len(req.Evidence), req.Policy.MinEvidence))
	}

	status := protocol.StatusInsufficientEvidence
	switch {
	case disputed > 0:
		status = protocol.StatusDisputed
		reasons = append(reasons, fmt.Sprintf("disputed: %d attestation(s) recorded a dispute or failure", disputed))
	case len(req.Evidence) < req.Policy.MinEvidence:
		// status remains insufficient; the reason was already recorded
	case verified >= req.Policy.MinVerifiers:
		status = protocol.StatusVerified
		reasons = append(reasons, fmt.Sprintf("quorum met: %d of %d required verifier attestations support the claim", verified, req.Policy.MinVerifiers))
		reasons = append(reasons, fmt.Sprintf("verified by: %v", verifiedBy))
	case verified > 0:
		status = protocol.StatusPartiallyVerified
		reasons = append(reasons, fmt.Sprintf("partial verification: %d supporting attestation(s), policy requires %d", verified, req.Policy.MinVerifiers))
	default:
		reasons = append(reasons, fmt.Sprintf("no supporting attestations: policy requires %d verifier(s)", req.Policy.MinVerifiers))
	}

	result := e.result(req, attestations, status, reasons)
	result.Attestations = valid
	return result
}

func (e Engine) result(req protocol.VerificationRequest, attestations []protocol.Attestation, status protocol.Status, reasons []string) protocol.VerificationResult {
	ids := make(map[string]bool, len(attestations))
	for _, a := range attestations {
		ids[a.VerifierID] = true
	}
	return protocol.VerificationResult{
		Version:       protocol.Version,
		ID:            req.ID + ":result",
		ClaimID:       req.Claim.ID,
		Status:        status,
		VerifierCount: len(ids),
		EvidenceCount: len(req.Evidence),
		Reasons:       reasons,
	}
}

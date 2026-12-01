package chaindrp

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Decentralized-Rights-Protocol/Dr-Protocol/internal/protocol"
)

// EvidenceCommitment mirrors Dr-Blockchain's MsgAnchorEvidence field for
// field (proto/drp/evidence/evidence.proto). It is the payload a relayer
// signs and broadcasts; it never carries raw evidence content.
type EvidenceCommitment struct {
	Submitter    string `json:"submitter"`
	CID          string `json:"cid"`
	ContentHash  string `json:"content_hash"`
	MetadataHash string `json:"metadata_hash"`
	EvidenceType string `json:"evidence_type"`
}

// Validate applies the chain's own MsgAnchorEvidence.ValidateBasic rules so
// invalid plans fail before they ever reach a relayer.
func (c EvidenceCommitment) Validate() error {
	if strings.TrimSpace(c.Submitter) == "" {
		return fmt.Errorf("chaindrp: submitter is required")
	}
	if strings.TrimSpace(c.CID) == "" {
		return fmt.Errorf("chaindrp: cid is required")
	}
	if strings.TrimSpace(c.ContentHash) == "" {
		return fmt.Errorf("chaindrp: content_hash is required")
	}
	if strings.TrimSpace(c.MetadataHash) == "" {
		return fmt.Errorf("chaindrp: metadata_hash is required")
	}
	return nil
}

// BuildEvidenceCommitment maps a protocol Evidence reference onto the chain's
// anchor message. The evidence CID must be supplied in evidence.Metadata["cid"]
// because the chain requires an IPFS (or compatible) content identifier; the
// content hash and metadata hash are derived from the evidence reference.
func BuildEvidenceCommitment(e protocol.Evidence, submitter string) (EvidenceCommitment, error) {
	if err := e.Validate(); err != nil {
		return EvidenceCommitment{}, fmt.Errorf("chaindrp: %w", err)
	}
	cid := e.Metadata["cid"]
	if strings.TrimSpace(cid) == "" {
		return EvidenceCommitment{}, fmt.Errorf("chaindrp: evidence %s has no cid metadata; pin the evidence and record the CID before anchoring", e.ID)
	}
	contentHash := e.ContentHash
	if !strings.HasPrefix(contentHash, "sha256:") {
		contentHash = "sha256:" + contentHash
	}
	metadataHash, err := protocol.CanonicalDigest(map[string]string(e.Metadata))
	if err != nil {
		return EvidenceCommitment{}, fmt.Errorf("chaindrp: digest evidence metadata: %w", err)
	}
	commitment := EvidenceCommitment{
		Submitter:    submitter,
		CID:          cid,
		ContentHash:  contentHash,
		MetadataHash: "sha256:" + metadataHash,
		EvidenceType: e.Type,
	}
	if err := commitment.Validate(); err != nil {
		return EvidenceCommitment{}, err
	}
	return commitment, nil
}

// CommitmentState tracks the local lifecycle of a planned anchor.
type CommitmentState string

const (
	CommitmentPlanned  CommitmentState = "planned"
	CommitmentAnchored CommitmentState = "anchored"
)

// PlannedCommitment is the unit of duplicate-submission protection. The
// EvidenceDigest is the idempotency key: anchoring the same evidence twice
// resolves to the same plan instead of creating a second on-chain record.
type PlannedCommitment struct {
	EvidenceDigest string             `json:"evidenceDigest"`
	Commitment     EvidenceCommitment `json:"commitment"`
	State          CommitmentState    `json:"state"`
	CommitmentID   string             `json:"commitmentId,omitempty"`
	PlannedAt      time.Time          `json:"plannedAt"`
	AnchoredAt     *time.Time         `json:"anchoredAt,omitempty"`
}

// AnchorLedger is a durable-ready local record of anchor plans. It prevents
// duplicate submissions across relayer retries and node restarts when backed
// by persistent storage in a future milestone.
type AnchorLedger struct {
	mu       sync.RWMutex
	byDigest map[string]*PlannedCommitment
}

func NewAnchorLedger() *AnchorLedger {
	return &AnchorLedger{byDigest: map[string]*PlannedCommitment{}}
}

// PlanAnchor returns the existing plan for the evidence digest or creates a
// new one. It never contacts the network, so planning is safe to retry.
func (l *AnchorLedger) PlanAnchor(e protocol.Evidence, submitter string) (PlannedCommitment, bool, error) {
	digest, err := e.Digest()
	if err != nil {
		return PlannedCommitment{}, false, fmt.Errorf("chaindrp: digest evidence: %w", err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if existing, ok := l.byDigest[digest]; ok {
		return *existing, true, nil
	}
	commitment, err := BuildEvidenceCommitment(e, submitter)
	if err != nil {
		return PlannedCommitment{}, false, err
	}
	plan := &PlannedCommitment{
		EvidenceDigest: digest,
		Commitment:     commitment,
		State:          CommitmentPlanned,
		PlannedAt:      time.Now().UTC(),
	}
	l.byDigest[digest] = plan
	return *plan, false, nil
}

// MarkAnchored records that a relayer successfully broadcast the anchor and
// the commitment is observable on-chain. The commitment ID should come from
// the chain (or be derived deterministically by the relayer).
func (l *AnchorLedger) MarkAnchored(evidenceDigest, commitmentID string) error {
	if strings.TrimSpace(commitmentID) == "" {
		return fmt.Errorf("chaindrp: commitment id is required to mark an anchor")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	plan, ok := l.byDigest[evidenceDigest]
	if !ok {
		return fmt.Errorf("chaindrp: no anchor plan for evidence digest %s", evidenceDigest)
	}
	now := time.Now().UTC()
	plan.State = CommitmentAnchored
	plan.CommitmentID = commitmentID
	plan.AnchoredAt = &now
	return nil
}

// Lookup returns the plan for an evidence digest.
func (l *AnchorLedger) Lookup(evidenceDigest string) (PlannedCommitment, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	plan, ok := l.byDigest[evidenceDigest]
	if !ok {
		return PlannedCommitment{}, false
	}
	return *plan, true
}

// AnchorRequestsBlocked returns the explicit reason anchoring cannot be
// automated end-to-end today. Integrators should call this before wiring a
// relayer so they receive an honest capability statement instead of a
// placeholder success.
func AnchorRequestsBlocked() error {
	return NotSupported("the chain's Msg mutation handlers are disabled pending authorization rules; broadcast must go through an authorized relayer once enabled")
}

// PlanJSON serializes a plan for relayer consumption.
func PlanJSON(p PlannedCommitment) ([]byte, error) { return json.Marshal(p) }

package network

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	drpcrypto "github.com/Decentralized-Rights-Protocol/Dr-Protocol/internal/crypto"
	"github.com/Decentralized-Rights-Protocol/Dr-Protocol/internal/protocol"
	"github.com/Decentralized-Rights-Protocol/Dr-Protocol/internal/store"
	"github.com/Decentralized-Rights-Protocol/Dr-Protocol/internal/verification"
)

// maxBodyBytes bounds request bodies so unauthenticated callers cannot exhaust
// node memory with oversized JSON payloads.
const maxBodyBytes = 1 << 20

type Server struct {
	Store     store.VerificationStore
	Engine    verification.Engine
	Registry  *Registry
	Peers     *PeerBook
	Signer    drpcrypto.ProofSigner
	Consensus *ConsensusAPI
	// AttestationMaxAge bounds how old a submitted attestation may be before
	// it is rejected and excluded from evaluation. Zero disables the window.
	AttestationMaxAge time.Duration
	// MaxFutureSkew bounds how far in the future an attestation timestamp may
	// be, rejecting obviously forged timestamps.
	MaxFutureSkew time.Duration
}

// Default attestation replay-protection windows.
const (
	DefaultAttestationMaxAge = 7 * 24 * time.Hour
	DefaultMaxFutureSkew     = 5 * time.Minute
)

// New retains the legacy Ed25519 default for compatibility. The default key is
// ephemeral and is suitable only for local development; production should use
// NewWithProofSigner with a provisioned persistent key.
func New(s store.VerificationStore) *Server {
	signer, _ := drpcrypto.NewSigner()
	return NewWithProofSigner(s, signer)
}

func NewWithProofSigner(s store.VerificationStore, signer drpcrypto.ProofSigner) *Server {
	srv := &Server{
		Store: s, Registry: NewRegistry(), Peers: NewPeerBook(), Signer: signer,
		AttestationMaxAge: DefaultAttestationMaxAge, MaxFutureSkew: DefaultMaxFutureSkew,
	}
	srv.Engine.VerifyAttestation = srv.attestationVerifier()
	return srv
}

// checkAttestationFreshness enforces the replay-protection timestamp window.
func (s *Server) checkAttestationFreshness(a protocol.Attestation, now time.Time) error {
	if a.CreatedAt.IsZero() {
		return errors.New("attestation requires createdAt")
	}
	if s.MaxFutureSkew > 0 && a.CreatedAt.After(now.Add(s.MaxFutureSkew)) {
		return errors.New("attestation createdAt is too far in the future")
	}
	if s.AttestationMaxAge > 0 && now.Sub(a.CreatedAt) > s.AttestationMaxAge {
		return errors.New("attestation is older than the acceptance window and may be a replay")
	}
	return nil
}

// attestationVerifier builds the pipeline hook that cryptographically verifies
// attestations against the registered verifier's key and algorithm.
func (s *Server) attestationVerifier() verification.AttestationVerifier {
	return func(a protocol.Attestation) error {
		var verifier Verifier
		found := false
		for _, v := range s.Registry.List() {
			if v.ID == a.VerifierID {
				verifier = v
				found = true
				break
			}
		}
		if !found || !verifier.Active || verifier.PublicKey == "" {
			return errors.New("verifier is not registered, active, or missing public key")
		}
		if err := s.checkAttestationFreshness(a, time.Now().UTC()); err != nil {
			return err
		}
		algorithm := a.SignatureAlgorithm
		if algorithm == "" {
			algorithm = drpcrypto.SignatureAlgorithmEd25519
		}
		verifierAlgorithm := verifier.SignatureAlgorithm
		if verifierAlgorithm == "" {
			verifierAlgorithm = drpcrypto.SignatureAlgorithmEd25519
		}
		if algorithm != verifierAlgorithm {
			return errors.New("attestation signature algorithm does not match registered verifier")
		}
		if !drpcrypto.VerifyAttestation(a, verifier.PublicKey) {
			return errors.New("invalid attestation signature")
		}
		return nil
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.health)
	mux.HandleFunc("/drp/v1/node/identity", s.nodeIdentity)
	mux.HandleFunc("/drp/v1/verify", s.verify)
	mux.HandleFunc("/drp/v1/proofs/", s.proof)
	mux.HandleFunc("/drp/v1/claims/", s.claim)
	mux.HandleFunc("/drp/v1/verifiers", s.verifiers)
	mux.HandleFunc("/drp/v1/peers", s.peers)
	mux.HandleFunc("/drp/v1/attestations", s.attestations)
	mux.HandleFunc("/drp/v1/revocations", s.revocations)
	mux.HandleFunc("/drp/v1/consensus/", s.consensusHandler)
	return mux
}

// nodeIdentity publishes signing-key metadata. Clients must authenticate
// this information independently before adding it to a trust bundle.
func (s *Server) nodeIdentity(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	writeJSON(w, 200, map[string]any{
		"protocol": "DRP", "signerId": s.Signer.SignerID(),
		"signatureAlgorithm": s.Signer.Algorithm(), "signerKeyId": s.Signer.KeyID(),
		"publicKey": s.Signer.PublicKeyEncoded(),
		"warning":   "public key metadata is not self-authenticating; verify signer identity out-of-band before trusting it",
	})
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{"status": "ok", "protocol": "DRP", "version": protocol.Version, "activeVerifiers": s.Registry.ActiveCount(), "peers": len(s.Peers.List())})
}

func (s *Server) verify(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var req protocol.VerificationRequest
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes)).Decode(&req) != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid JSON"})
		return
	}
	if err := req.Validate(); err != nil {
		writeJSON(w, 422, map[string]string{"error": err.Error()})
		return
	}
	// Replay protection: a request ID is immutable. Identical resubmissions are
	// answered idempotently; conflicting content is rejected.
	if existing, ok := s.Store.GetRequest(req.ID); ok {
		if !sameJSONValue(existing, req) {
			writeJSON(w, 409, map[string]string{"error": "request id already exists with different content"})
			return
		}
		if proof, ok := s.Store.GetProof(req.ID + ":proof"); ok {
			attestations := s.Store.GetAttestations(req.Claim.ID)
			writeJSON(w, 200, map[string]any{"result": s.Engine.EvaluateAt(req, attestations), "proof": proof, "replayed": true})
			return
		}
	}
	s.Store.PutRequest(req)
	attestations := s.Store.GetAttestations(req.Claim.ID)
	result := s.Engine.EvaluateAt(req, attestations)
	proof, err := s.buildSignedProof(req, result)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	s.Store.PutProof(proof)
	writeJSON(w, 202, map[string]any{"result": result, "proof": proof, "network": "DRP Verification Network"})
}

// buildSignedProof assembles and signs a proof for a verification result.
func (s *Server) buildSignedProof(req protocol.VerificationRequest, result protocol.VerificationResult) (protocol.Proof, error) {
	digest, _ := protocol.CanonicalDigest(req.Claim)
	policyDigest, _ := protocol.CanonicalDigest(req.Policy)
	evidenceDigests := make([]string, 0, len(req.Evidence))
	for _, e := range req.Evidence {
		d, _ := protocol.CanonicalDigest(e)
		evidenceDigests = append(evidenceDigests, d)
	}
	proof := protocol.Proof{
		Version: protocol.Version, ID: req.ID + ":proof", ClaimDigest: digest,
		PolicyDigest: policyDigest, EvidenceDigests: evidenceDigests, Result: result,
		SignatureAlgorithm: s.Signer.Algorithm(), SignerID: s.Signer.SignerID(), SignerKeyID: s.Signer.KeyID(), CreatedAt: time.Now().UTC(),
	}
	payload, err := protocol.ProofSigningBytes(proof)
	if err != nil {
		return protocol.Proof{}, errors.New("could not serialize proof")
	}
	proof.Signature, err = s.Signer.SignProof(payload)
	if err != nil {
		return protocol.Proof{}, errors.New("could not sign proof")
	}
	return proof, nil
}

func (s *Server) attestations(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		writeJSON(w, 200, map[string]any{"attestations": s.Store.GetAttestations(r.URL.Query().Get("claimId"))})
		return
	}
	if r.Method != "POST" {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var a protocol.Attestation
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes)).Decode(&a) != nil || a.ID == "" || a.VerifierID == "" || a.ClaimID == "" {
		writeJSON(w, 400, map[string]string{"error": "invalid attestation"})
		return
	}
	var verifier Verifier
	found := false
	for _, v := range s.Registry.List() {
		if v.ID == a.VerifierID {
			verifier = v
			found = true
			break
		}
	}
	if !found || !verifier.Active || verifier.PublicKey == "" {
		writeJSON(w, 403, map[string]string{"error": "verifier is not registered, active, or missing public key"})
		return
	}
	attestationAlgorithm := a.SignatureAlgorithm
	if attestationAlgorithm == "" {
		attestationAlgorithm = drpcrypto.SignatureAlgorithmEd25519
	}
	verifierAlgorithm := verifier.SignatureAlgorithm
	if verifierAlgorithm == "" {
		verifierAlgorithm = drpcrypto.SignatureAlgorithmEd25519
	}
	if attestationAlgorithm != verifierAlgorithm {
		writeJSON(w, 401, map[string]string{"error": "attestation signature algorithm does not match registered verifier"})
		return
	}
	if !drpcrypto.VerifyAttestation(a, verifier.PublicKey) {
		writeJSON(w, 401, map[string]string{"error": "invalid attestation signature"})
		return
	}
	if err := s.checkAttestationFreshness(a, time.Now().UTC()); err != nil {
		writeJSON(w, 422, map[string]string{"error": err.Error()})
		return
	}
	// Replay protection: an attestation ID is immutable.
	if existing, ok := s.Store.GetAttestation(a.ID); ok {
		if sameJSONValue(existing, a) {
			writeJSON(w, 200, map[string]any{"status": "already_present", "id": a.ID})
			return
		}
		writeJSON(w, 409, map[string]string{"error": "attestation id already exists with different content"})
		return
	}
	s.Store.PutAttestation(a)
	writeJSON(w, 201, a)
}

func (s *Server) claim(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/drp/v1/claims/")
	req, ok := s.Store.GetRequest(id)
	if !ok {
		writeJSON(w, 404, map[string]string{"error": "claim/request not found"})
		return
	}
	writeJSON(w, 200, req)
}

func (s *Server) proof(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/drp/v1/proofs/")
	if renewOnly := strings.HasSuffix(id, "/renew"); renewOnly {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]string{"error": "method not allowed"})
			return
		}
		s.renewProof(w, r, strings.TrimSuffix(id, "/renew"))
		return
	}
	if r.Method != "GET" {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	verifyOnly := strings.HasSuffix(id, "/verify")
	if verifyOnly {
		id = strings.TrimSuffix(id, "/verify")
	}
	if id == "" || strings.Contains(id, "/") {
		writeJSON(w, 404, map[string]string{"error": "proof not found"})
		return
	}
	p, ok := s.Store.GetProof(id)
	if !ok {
		writeJSON(w, 404, map[string]string{"error": "proof not found"})
		return
	}
	if !verifyOnly {
		status, reason := s.effectiveStatus(p, time.Now().UTC())
		writeJSON(w, 200, map[string]any{"proof": p, "effectiveStatus": status, "statusReason": reason, "asOf": time.Now().UTC().Format(time.RFC3339)})
		return
	}
	payload, err := protocol.ProofSigningBytes(p)
	trustedSigner := p.SignerID == s.Signer.SignerID() && p.SignatureAlgorithm == s.Signer.Algorithm() && p.SignerKeyID == s.Signer.KeyID()
	valid := err == nil && trustedSigner && s.Signer.VerifyProof(payload, p.Signature)
	asOf := time.Now().UTC()
	if raw := r.URL.Query().Get("asOf"); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": "asOf must be an RFC3339 timestamp"})
			return
		}
		asOf = parsed
	}
	status, reason := s.effectiveStatus(p, asOf)
	writeJSON(w, 200, map[string]any{"proofId": p.ID, "valid": valid, "trustedSigner": trustedSigner, "signerId": p.SignerID, "signerKeyId": p.SignerKeyID, "signatureAlgorithm": p.SignatureAlgorithm, "effectiveStatus": status, "statusReason": reason, "asOf": asOf.Format(time.RFC3339)})
}

// renewProof issues a renewed proof only after successful re-verification.
// Revoked proofs are never renewable; expired proofs renew only if the stored
// request still evaluates to VERIFIED with the attestations now on record.
func (s *Server) renewProof(w http.ResponseWriter, r *http.Request, proofID string) {
	if proofID == "" || strings.Contains(proofID, "/") {
		writeJSON(w, 404, map[string]string{"error": "proof not found"})
		return
	}
	p, ok := s.Store.GetProof(proofID)
	if !ok {
		writeJSON(w, 404, map[string]string{"error": "proof not found"})
		return
	}
	now := time.Now().UTC()
	status, statusReason := s.effectiveStatus(p, now)
	if status == protocol.StatusRevoked {
		writeJSON(w, 409, map[string]any{"error": "revoked proofs cannot be renewed", "statusReason": statusReason})
		return
	}
	reqID := strings.TrimSuffix(proofID, ":proof")
	req, found := s.Store.GetRequest(reqID)
	if !found {
		writeJSON(w, 409, map[string]string{"error": "original verification request not found; renewal requires re-verification"})
		return
	}
	fresh := s.Engine.EvaluateAt(req, s.Store.GetAttestations(req.Claim.ID))
	if fresh.Status != protocol.StatusVerified {
		writeJSON(w, 409, map[string]any{"error": "renewal requires successful re-verification", "status": fresh.Status, "reasons": fresh.Reasons})
		return
	}
	expiresAt, err := s.renewalExpiry(p, r, now)
	if err != nil {
		writeJSON(w, 422, map[string]string{"error": err.Error()})
		return
	}
	renewed, err := s.buildSignedProof(req, fresh)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	renewed.ID = fmt.Sprintf("%s:renewed-%d", p.ID, now.UnixNano())
	renewed.RenewedFrom = p.ID
	renewed.ExpiresAt = expiresAt
	// Re-sign: RenewedFrom and ExpiresAt are part of the signed payload.
	payload, err := protocol.ProofSigningBytes(renewed)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "could not serialize renewed proof"})
		return
	}
	renewed.Signature, err = s.Signer.SignProof(payload)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "could not sign renewed proof"})
		return
	}
	s.Store.PutProof(renewed)
	writeJSON(w, 201, map[string]any{"proof": renewed, "renewedFrom": p.ID, "reverified": true, "priorStatus": status})
}

// renewalExpiry resolves the renewed proof's expiration: an explicit body
// value wins, otherwise the original validity duration is preserved.
func (s *Server) renewalExpiry(p protocol.Proof, r *http.Request, now time.Time) (*time.Time, error) {
	var body struct {
		ExpiresAt string `json:"expiresAt"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxBodyBytes)).Decode(&body)
	}
	if body.ExpiresAt != "" {
		parsed, err := time.Parse(time.RFC3339, body.ExpiresAt)
		if err != nil {
			return nil, errors.New("expiresAt must be an RFC3339 timestamp")
		}
		if !parsed.After(now) {
			return nil, errors.New("expiresAt must be in the future")
		}
		return &parsed, nil
	}
	if p.ExpiresAt == nil {
		return nil, errors.New("expiresAt is required to renew a proof without an expiration")
	}
	validity := p.ExpiresAt.Sub(p.CreatedAt)
	renewed := now.Add(validity)
	return &renewed, nil
}

// effectiveStatus resolves a proof's operational status at a point in time,
// combining the verified result with expiration and revocation state.
func (s *Server) effectiveStatus(p protocol.Proof, now time.Time) (protocol.Status, string) {
	base := p.Result.Status
	if base == protocol.StatusRevoked || base == protocol.StatusExpired {
		return base, "result already recorded as " + string(base)
	}
	var revocation *protocol.Revocation
	if r, ok := s.Store.GetRevocation(p.ID); ok {
		revocation = &r
	}
	return protocol.EffectiveStatus(base, p.ExpiresAt, revocation, now)
}

func (s *Server) revocations(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		target := r.URL.Query().Get("targetId")
		if target == "" {
			writeJSON(w, 400, map[string]string{"error": "targetId query parameter is required"})
			return
		}
		rev, ok := s.Store.GetRevocation(target)
		if !ok {
			writeJSON(w, 404, map[string]string{"error": "no revocation recorded for target"})
			return
		}
		writeJSON(w, 200, rev)
		return
	}
	if r.Method != "POST" {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var rev protocol.Revocation
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes)).Decode(&rev) != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid JSON"})
		return
	}
	if rev.Version == "" {
		rev.Version = protocol.Version
	}
	if rev.CreatedAt.IsZero() {
		rev.CreatedAt = time.Now().UTC()
	}
	if err := rev.Validate(); err != nil {
		writeJSON(w, 422, map[string]string{"error": err.Error()})
		return
	}
	if _, ok := s.Store.GetProof(rev.TargetID); !ok {
		writeJSON(w, 404, map[string]string{"error": "revocation target proof not found"})
		return
	}
	issuer, ok := s.findVerifier(rev.IssuerID)
	if !ok || !issuer.Active || issuer.PublicKey == "" {
		writeJSON(w, 403, map[string]string{"error": "revocation issuer is not a registered, active verifier with a public key"})
		return
	}
	algorithm := rev.SignatureAlgorithm
	if algorithm == "" {
		algorithm = drpcrypto.SignatureAlgorithmEd25519
	}
	issuerAlgorithm := issuer.SignatureAlgorithm
	if issuerAlgorithm == "" {
		issuerAlgorithm = drpcrypto.SignatureAlgorithmEd25519
	}
	if algorithm != issuerAlgorithm {
		writeJSON(w, 401, map[string]string{"error": "revocation signature algorithm does not match registered issuer"})
		return
	}
	if err := drpcrypto.VerifyRevocation(rev, issuer.PublicKey); err != nil {
		writeJSON(w, 401, map[string]string{"error": err.Error()})
		return
	}
	s.Store.PutRevocation(rev)
	writeJSON(w, 201, rev)
}

func (s *Server) findVerifier(id string) (Verifier, bool) {
	for _, v := range s.Registry.List() {
		if v.ID == id {
			return v, true
		}
	}
	return Verifier{}, false
}

func (s *Server) verifiers(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		writeJSON(w, 200, map[string]any{"verifiers": s.Registry.List()})
		return
	}
	if r.Method == "POST" {
		var v Verifier
		if json.NewDecoder(r.Body).Decode(&v) != nil || v.ID == "" {
			writeJSON(w, 400, map[string]string{"error": "invalid verifier"})
			return
		}
		s.Registry.Register(v)
		writeJSON(w, 201, v)
		return
	}
	writeJSON(w, 405, map[string]string{"error": "method not allowed"})
}
func (s *Server) peers(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		writeJSON(w, 200, map[string]any{"peers": s.Peers.List()})
		return
	}
	if r.Method == "POST" {
		var p Peer
		if json.NewDecoder(r.Body).Decode(&p) != nil || p.ID == "" || p.Address == "" {
			writeJSON(w, 400, map[string]string{"error": "invalid peer"})
			return
		}
		p.LastSeen = time.Now().UTC()
		s.Peers.Upsert(p)
		writeJSON(w, 201, p)
		return
	}
	writeJSON(w, 405, map[string]string{"error": "method not allowed"})
}
func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
func NewRequest(id, subject, typ, statement string, evidence []protocol.Evidence) protocol.VerificationRequest {
	return protocol.VerificationRequest{Version: protocol.Version, ID: id, Claim: protocol.Claim{Version: protocol.Version, ID: id + ":claim", Subject: subject, Type: typ, Statement: statement, CreatedAt: time.Now().UTC()}, Evidence: evidence, Policy: protocol.VerificationPolicy{Version: protocol.Version, ID: id + ":policy", MinVerifiers: 2, MinEvidence: 1}, CreatedAt: time.Now().UTC()}
}

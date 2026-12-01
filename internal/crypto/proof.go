package crypto

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"

	"github.com/Decentralized-Rights-Protocol/Dr-Protocol/internal/pqc"
	"github.com/Decentralized-Rights-Protocol/Dr-Protocol/internal/protocol"
)

func (s *Signer) PublicKeyString() string { return base64.RawURLEncoding.EncodeToString(s.Public) }

// VerifyProof verifies a proof using the algorithm declared in the signed
// envelope. An omitted algorithm retains legacy Ed25519 behavior.
func VerifyProof(p protocol.Proof, publicKey string) bool {
	algorithm := p.SignatureAlgorithm
	if algorithm == "" {
		algorithm = SignatureAlgorithmEd25519
	}
	pub, err := base64.RawURLEncoding.DecodeString(publicKey)
	if err != nil {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(p.Signature)
	if err != nil {
		return false
	}
	p.Signature = ""
	payload, err := json.Marshal(p)
	if err != nil {
		return false
	}
	switch algorithm {
	case SignatureAlgorithmEd25519:
		if len(pub) != ed25519.PublicKeySize {
			return false
		}
		return ed25519.Verify(ed25519.PublicKey(pub), payload, sig)
	case SignatureAlgorithmMLDSA44:
		valid, verifyErr := pqc.Verify(pub, payload, sig)
		return verifyErr == nil && valid
	default:
		return false
	}
}

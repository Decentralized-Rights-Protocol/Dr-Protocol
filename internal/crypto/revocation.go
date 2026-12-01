// Package crypto provides the cryptographic primitives of the DRP protocol.
package crypto

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/Decentralized-Rights-Protocol/Dr-Protocol/internal/pqc"
	"github.com/Decentralized-Rights-Protocol/Dr-Protocol/internal/protocol"
)

// VerifyRevocation verifies a signed revocation using the algorithm declared in
// the revocation envelope. An omitted algorithm retains legacy Ed25519 behavior.
func VerifyRevocation(r protocol.Revocation, publicKey string) error {
	if err := r.Validate(); err != nil {
		return err
	}
	algorithm := r.SignatureAlgorithm
	if algorithm == "" {
		algorithm = SignatureAlgorithmEd25519
	}
	pub, err := base64.RawURLEncoding.DecodeString(publicKey)
	if err != nil {
		return errors.New("invalid base64url issuer public key")
	}
	sig, err := base64.RawURLEncoding.DecodeString(r.Signature)
	if err != nil {
		return errors.New("invalid base64url revocation signature")
	}
	payload, err := protocol.RevocationSigningBytes(r)
	if err != nil {
		return err
	}
	switch algorithm {
	case SignatureAlgorithmEd25519:
		if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(pub), payload, sig) {
			return errors.New("invalid Ed25519 revocation signature")
		}
	case SignatureAlgorithmMLDSA44:
		valid, verifyErr := pqc.Verify(pub, payload, sig)
		if verifyErr != nil {
			return fmt.Errorf("invalid ML-DSA-44 revocation: %w", verifyErr)
		}
		if !valid {
			return errors.New("invalid ML-DSA-44 revocation signature")
		}
	default:
		return fmt.Errorf("unsupported revocation signature algorithm %q", algorithm)
	}
	return nil
}

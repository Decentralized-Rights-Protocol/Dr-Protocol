package store

import (
	"encoding/json"
	"fmt"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/util"

	"github.com/Decentralized-Rights-Protocol/Dr-Protocol/internal/protocol"
)

// DurableStore is a LevelDB-backed VerificationStore. Records are stored as
// canonical JSON; attestations carry a claim index for GetAttestations.
type DurableStore struct {
	db *leveldb.DB
}

// OpenDurable opens (creating if needed) a durable verification store.
func OpenDurable(path string) (*DurableStore, error) {
	db, err := leveldb.OpenFile(path, nil)
	if err != nil {
		return nil, fmt.Errorf("open DRP verification store: %w", err)
	}
	return &DurableStore{db: db}, nil
}

// Close releases the underlying database handle.
func (s *DurableStore) Close() error { return s.db.Close() }

func (s *DurableStore) PutRequest(r protocol.VerificationRequest) { s.put(keyRequest, r.ID, r) }

func (s *DurableStore) GetRequest(id string) (protocol.VerificationRequest, bool) {
	var r protocol.VerificationRequest
	ok, err := s.get(keyRequest, id, &r)
	if err != nil || !ok {
		return protocol.VerificationRequest{}, false
	}
	return r, true
}

func (s *DurableStore) PutProof(p protocol.Proof) { s.put(keyProof, p.ID, p) }

func (s *DurableStore) GetProof(id string) (protocol.Proof, bool) {
	var p protocol.Proof
	ok, err := s.get(keyProof, id, &p)
	if err != nil || !ok {
		return protocol.Proof{}, false
	}
	return p, true
}

// PutAttestation stores the attestation and its claim index entry atomically.
func (s *DurableStore) PutAttestation(a protocol.Attestation) {
	batch := new(leveldb.Batch)
	attBytes, err := json.Marshal(a)
	if err != nil {
		return
	}
	batch.Put(append([]byte(keyAttestation), a.ID...), attBytes)
	batch.Put(append([]byte(keyAttestationClaim+a.ClaimID+"/"), a.ID...), attBytes)
	_ = s.db.Write(batch, nil)
}

func (s *DurableStore) GetAttestation(id string) (protocol.Attestation, bool) {
	var a protocol.Attestation
	ok, err := s.get(keyAttestation, id, &a)
	if err != nil || !ok {
		return protocol.Attestation{}, false
	}
	return a, true
}

func (s *DurableStore) GetAttestations(claimID string) []protocol.Attestation {
	out := []protocol.Attestation{}
	iter := s.db.NewIterator(util.BytesPrefix([]byte(keyAttestationClaim+claimID+"/")), nil)
	defer iter.Release()
	for iter.Next() {
		var a protocol.Attestation
		if err := json.Unmarshal(iter.Value(), &a); err != nil {
			continue
		}
		out = append(out, a)
	}
	return out
}

func (s *DurableStore) PutRevocation(r protocol.Revocation) { s.put(keyRevocation, r.TargetID, r) }

func (s *DurableStore) GetRevocation(targetID string) (protocol.Revocation, bool) {
	var r protocol.Revocation
	ok, err := s.get(keyRevocation, targetID, &r)
	if err != nil || !ok {
		return protocol.Revocation{}, false
	}
	return r, true
}

const (
	keyRequest          = "req:"
	keyProof            = "proof:"
	keyAttestation      = "att:"
	keyAttestationClaim = "attclaim:"
	keyRevocation       = "rev:"
)

func (s *DurableStore) put(prefix, id string, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		return
	}
	_ = s.db.Put([]byte(prefix+id), raw, nil)
}

func (s *DurableStore) get(prefix, id string, into any) (bool, error) {
	raw, err := s.db.Get([]byte(prefix+id), nil)
	if err == leveldb.ErrNotFound {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(raw, into); err != nil {
		return false, fmt.Errorf("decode %s%s: %w", prefix, id, err)
	}
	return true, nil
}

var _ VerificationStore = (*DurableStore)(nil)
var _ VerificationStore = (*Store)(nil)

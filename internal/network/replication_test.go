package network

import (
	"net/http/httptest"
	"testing"

	"github.com/Decentralized-Rights-Protocol/Dr-Protocol/internal/protocol"
	"github.com/Decentralized-Rights-Protocol/Dr-Protocol/internal/store"
)

func TestTwoNodeProofReplication(t *testing.T) {
	nodeA := New(store.New())
	nodeB := New(store.New())

	proofReq := NewRequest("r1", "alice", "activity", "performed X", nil)
	proofReq.Evidence = []protocol.Evidence{{Version: protocol.Version, ID: "e1", SourceID: "phone", Type: "attestation", ContentHash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}}

	body, err := jsonBody(proofReq)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/drp/v1/verify", body)
	rec := httptest.NewRecorder()
	nodeA.Handler().ServeHTTP(rec, req)
	if rec.Code != 202 {
		t.Fatalf("node A verification status = %d, want 202", rec.Code)
	}

	proof, ok := nodeA.Store.GetProof("r1:proof")
	if !ok {
		t.Fatal("node A did not persist proof")
	}

	nodeB.Peers.Upsert(Peer{ID: nodeA.Signer.PublicKeyString(), Address: "node-a"})

	ts := httptest.NewServer(NewReplicationHandler(nodeB))
	defer ts.Close()

	peer := Peer{ID: nodeA.Signer.PublicKeyString(), Address: ts.URL}
	if err := nodeA.ReplicateProof(testContext(), peer, proof); err != nil {
		t.Fatalf("replication failed: %v", err)
	}

	replicated, ok := nodeB.Store.GetProof(proof.ID)
	if !ok {
		t.Fatal("node B did not persist replicated proof")
	}
	if !sameJSON(proof, replicated) {
		t.Fatal("node B proof differs from node A proof")
	}

	if err := nodeA.ReplicateProof(testContext(), peer, proof); err != nil {
		t.Fatalf("idempotent replay failed: %v", err)
	}
}

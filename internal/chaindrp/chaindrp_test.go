package chaindrp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Decentralized-Rights-Protocol/Dr-Protocol/internal/protocol"
)

const testHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func testEvidence(cid string) protocol.Evidence {
	return protocol.Evidence{
		Version:     protocol.Version,
		ID:          "evidence-1",
		SourceID:    "source-1",
		Type:        "activity-log",
		ContentHash: testHash,
		Metadata:    map[string]string{"cid": cid, "origin": "test"},
	}
}

// newChainFixture serves the documented CometBFT RPC and evidence REST routes.
func newChainFixture(t *testing.T, failFirst int) (*httptest.Server, *int) {
	t.Helper()
	failures := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{}"))
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, _ *http.Request) {
		if failures < failFirst {
			failures++
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"result": map[string]any{
				"node_info": map[string]any{"network": "drp-testnet-1", "moniker": "fixture"},
				"sync_info": map[string]any{"latest_block_height": "42", "latest_block_hash": "ABCD"},
			},
		})
	})
	mux.HandleFunc("/drp/evidence/", func(w http.ResponseWriter, r *http.Request) {
		commitmentID := r.URL.Path[len("/drp/evidence/"):]
		if commitmentID == "commitment-1" {
			record, _ := json.Marshal(map[string]any{
				"cid": "bafkfixture", "content_hash": "sha256:" + testHash,
				"meta_hash": "sha256:deadbeef", "evidence_type": "activity-log",
				"submitter": "drp1submitter", "revoked": false,
			})
			_ = json.NewEncoder(w).Encode(map[string]any{
				"record_json": base64.StdEncoding.EncodeToString(record),
			})
			return
		}
		http.NotFound(w, r)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server, &failures
}

func newTestClient(t *testing.T, rpcURL, restURL string) *Client {
	t.Helper()
	cfg := TestnetConfig("drp-testnet-1")
	cfg.RPCBaseURL = rpcURL
	cfg.RESTURL = restURL
	cfg.MaxRetries = 3
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

func TestClientStatusAndHealth(t *testing.T) {
	server, _ := newChainFixture(t, 0)
	client := newTestClient(t, server.URL, server.URL)

	if err := client.Health(context.Background()); err != nil {
		t.Fatalf("health: %v", err)
	}
	status, err := client.Status(context.Background())
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if status.ChainID != "drp-testnet-1" || status.LatestBlockHeight != 42 {
		t.Fatalf("unexpected status: %+v", status)
	}
}

func TestClientRetriesTransientFailures(t *testing.T) {
	server, failures := newChainFixture(t, 2)
	client := newTestClient(t, server.URL, server.URL)

	status, err := client.Status(context.Background())
	if err != nil {
		t.Fatalf("status after retries: %v", err)
	}
	if status.LatestBlockHeight != 42 {
		t.Fatalf("unexpected height: %d", status.LatestBlockHeight)
	}
	if *failures != 2 {
		t.Fatalf("expected 2 transient failures, saw %d", *failures)
	}
}

func TestClientCommitmentFoundAndMissing(t *testing.T) {
	server, _ := newChainFixture(t, 0)
	client := newTestClient(t, server.URL, server.URL)
	ctx := context.Background()

	record, ok, err := client.Commitment(ctx, "commitment-1")
	if err != nil || !ok {
		t.Fatalf("commitment-1: ok=%v err=%v", ok, err)
	}
	if record.CID != "bafkfixture" || record.ContentHash != "sha256:"+testHash || record.Submitter != "drp1submitter" {
		t.Fatalf("unexpected record: %+v", record)
	}
	if _, ok, err := client.Commitment(ctx, "commitment-missing"); err != nil || ok {
		t.Fatalf("missing commitment: ok=%v err=%v", ok, err)
	}
}

func TestDisabledClient(t *testing.T) {
	if _, err := NewClient(Config{}); err != ErrDisabled {
		t.Fatalf("expected ErrDisabled, got %v", err)
	}
}

func TestBuildEvidenceCommitment(t *testing.T) {
	commitment, err := BuildEvidenceCommitment(testEvidence("bafkfixture"), "drp1submitter")
	if err != nil {
		t.Fatalf("BuildEvidenceCommitment: %v", err)
	}
	if commitment.CID != "bafkfixture" || commitment.ContentHash != "sha256:"+testHash || commitment.EvidenceType != "activity-log" {
		t.Fatalf("unexpected commitment: %+v", commitment)
	}
	if err := commitment.Validate(); err != nil {
		t.Fatalf("commitment.Validate: %v", err)
	}

	if _, err := BuildEvidenceCommitment(testEvidence(""), "drp1submitter"); err == nil {
		t.Fatal("expected error for missing CID")
	}
}

func TestAnchorLedgerDuplicatePrevention(t *testing.T) {
	ledger := NewAnchorLedger()
	evidence := testEvidence("bafkfixture")

	plan, existed, err := ledger.PlanAnchor(evidence, "drp1submitter")
	if err != nil || existed {
		t.Fatalf("first plan: existed=%v err=%v", existed, err)
	}
	if plan.State != CommitmentPlanned {
		t.Fatalf("expected planned, got %s", plan.State)
	}

	again, existed, err := ledger.PlanAnchor(evidence, "drp1submitter")
	if err != nil || !existed {
		t.Fatalf("second plan: existed=%v err=%v", existed, err)
	}
	if again.EvidenceDigest != plan.EvidenceDigest {
		t.Fatal("duplicate plan created a new idempotency key")
	}

	if err := ledger.MarkAnchored(plan.EvidenceDigest, "commitment-1"); err != nil {
		t.Fatalf("MarkAnchored: %v", err)
	}
	stored, ok := ledger.Lookup(plan.EvidenceDigest)
	if !ok || stored.State != CommitmentAnchored || stored.CommitmentID != "commitment-1" || stored.AnchoredAt == nil {
		t.Fatalf("unexpected stored plan: %+v", stored)
	}
}

func TestAnchorRequestsBlockedIsNotSupported(t *testing.T) {
	err := AnchorRequestsBlocked()
	unsupported, ok := err.(*NotSupportedError)
	if !ok {
		t.Fatalf("expected NotSupportedError, got %v", err)
	}
	if unsupported.Reason == "" {
		t.Fatal("expected an explanatory reason")
	}
}

func TestMainnetConfigRequiresExplicitEndpoints(t *testing.T) {
	cfg := MainnetConfig("drp-mainnet-1", "https://rpc.example", "https://api.example")
	if cfg.Network != NetworkMainnet || !cfg.Enabled {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if err := cfg.validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if _, err := NewClient(MainnetConfig("drp-mainnet-1", "", "")); err == nil {
		t.Fatal("expected error for mainnet config without endpoints")
	}
}

package chaindrp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ChainStatus is the reduced CometBFT RPC /status result the protocol relies on.
type ChainStatus struct {
	ChainID           string
	LatestBlockHeight uint64
	LatestBlockHash   string
	NodeMoniker       string
	Raw               json.RawMessage
}

// CommitmentRecord is a decoded evidence commitment queried from the chain.
// The chain stores only commitments (CID and hashes), never raw evidence.
type CommitmentRecord struct {
	CommitmentID string
	CID          string
	ContentHash  string
	MetadataHash string
	EvidenceType string
	Submitter    string
	Revoked      bool
	Raw          json.RawMessage
}

// TypedError distinguishes transient network conditions (retryable) from
// permanent rejections (not retryable).
type TypedError struct {
	Transient bool
	Status    int
	Message   string
}

func (e *TypedError) Error() string { return e.Message }

func transientErr(status int, format string, args ...any) error {
	return &TypedError{Transient: true, Status: status, Message: fmt.Sprintf(format, args...)}
}

func permanentErr(status int, format string, args ...any) error {
	return &TypedError{Transient: false, Status: status, Message: fmt.Sprintf(format, args...)}
}

// IsTransient reports whether an adapter error is worth retrying.
func IsTransient(err error) bool {
	var typed *TypedError
	return errors.As(err, &typed) && typed.Transient
}

// Client is the read-side adapter for Dr-Blockchain.
type Client struct {
	cfg  Config
	http *http.Client
}

func NewClient(cfg Config) (*Client, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	cfg = cfg.withDefaults()
	return &Client{cfg: cfg, http: &http.Client{Timeout: cfg.Timeout}}, nil
}

func (c *Client) Config() Config { return c.cfg }

// Health checks CometBFT RPC /health. It returns nil when the node answers.
func (c *Client) Health(ctx context.Context) error {
	_, err := c.get(ctx, c.cfg.RPCBaseURL+"/health")
	return err
}

// Status queries CometBFT RPC /status.
func (c *Client) Status(ctx context.Context) (ChainStatus, error) {
	body, err := c.get(ctx, c.cfg.RPCBaseURL+"/status")
	if err != nil {
		return ChainStatus{}, err
	}
	var envelope struct {
		Result struct {
			NodeInfo struct {
				Network string `json:"network"`
				Moniker string `json:"moniker"`
			} `json:"node_info"`
			SyncInfo struct {
				LatestBlockHeight string `json:"latest_block_height"`
				LatestBlockHash   string `json:"latest_block_hash"`
			} `json:"sync_info"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return ChainStatus{}, fmt.Errorf("chaindrp: decode status response: %w", err)
	}
	height := uint64(0)
	_, _ = fmt.Sscanf(envelope.Result.SyncInfo.LatestBlockHeight, "%d", &height)
	return ChainStatus{
		ChainID:           envelope.Result.NodeInfo.Network,
		LatestBlockHeight: height,
		LatestBlockHash:   envelope.Result.SyncInfo.LatestBlockHash,
		NodeMoniker:       envelope.Result.NodeInfo.Moniker,
		Raw:               body,
	}, nil
}

// Commitment queries the evidence module's gRPC-gateway REST route
// GET /drp/evidence/{commitment_id}. The response carries RecordJson (base64
// JSON of the keeper record). ok is false when the commitment does not exist.
func (c *Client) Commitment(ctx context.Context, commitmentID string) (CommitmentRecord, bool, error) {
	if strings.TrimSpace(commitmentID) == "" {
		return CommitmentRecord{}, false, permanentErr(http.StatusBadRequest, "chaindrp: commitment id is required")
	}
	body, err := c.get(ctx, c.cfg.RESTURL+"/drp/evidence/"+commitmentID)
	if err != nil {
		var typed *TypedError
		if errors.As(err, &typed) && typed.Status == http.StatusNotFound {
			return CommitmentRecord{}, false, nil
		}
		return CommitmentRecord{}, false, err
	}
	var envelope struct {
		RecordJson []byte `json:"record_json"`
		RecordJSON []byte `json:"recordJson"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return CommitmentRecord{}, false, fmt.Errorf("chaindrp: decode commitment response: %w", err)
	}
	record := envelope.RecordJson
	if len(record) == 0 {
		record = envelope.RecordJSON
	}
	if len(record) == 0 {
		return CommitmentRecord{}, false, fmt.Errorf("chaindrp: commitment response contained no record")
	}
	var fields struct {
		CID          string `json:"cid"`
		ContentHash  string `json:"content_hash"`
		ContentH     string `json:"contentHash"`
		MetadataHash string `json:"meta_hash"`
		MetadataH    string `json:"metadataHash"`
		EvidenceType string `json:"evidence_type"`
		EvidenceT    string `json:"evidenceType"`
		Submitter    string `json:"submitter"`
		Revoked      bool   `json:"revoked"`
	}
	if err := json.Unmarshal(record, &fields); err != nil {
		return CommitmentRecord{}, false, fmt.Errorf("chaindrp: decode commitment record: %w", err)
	}
	contentHash := fields.ContentHash
	if contentHash == "" {
		contentHash = fields.ContentH
	}
	metaHash := fields.MetadataHash
	if metaHash == "" {
		metaHash = fields.MetadataH
	}
	evType := fields.EvidenceType
	if evType == "" {
		evType = fields.EvidenceT
	}
	return CommitmentRecord{
		CommitmentID: commitmentID,
		CID:          fields.CID,
		ContentHash:  contentHash,
		MetadataHash: metaHash,
		EvidenceType: evType,
		Submitter:    fields.Submitter,
		Revoked:      fields.Revoked,
		Raw:          record,
	}, true, nil
}

// get performs a GET with bounded retries on transient failures (network
// errors and HTTP 5xx). Retries use small linear backoff and respect ctx.
func (c *Client) get(ctx context.Context, url string) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt <= c.cfg.MaxRetries; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt) * 100 * time.Millisecond):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, fmt.Errorf("chaindrp: build request: %w", err)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			lastErr = transientErr(0, "chaindrp: request to %s failed: %v", url, err)
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = transientErr(resp.StatusCode, "chaindrp: read response from %s: %v", url, readErr)
			continue
		}
		if resp.StatusCode >= 500 {
			lastErr = transientErr(resp.StatusCode, "chaindrp: %s returned %d", url, resp.StatusCode)
			continue
		}
		if resp.StatusCode >= 400 {
			return nil, permanentErr(resp.StatusCode, "chaindrp: %s returned %d", url, resp.StatusCode)
		}
		return body, nil
	}
	return nil, lastErr
}

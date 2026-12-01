// Package chaindrp is Dr-Protocol's adapter for Dr-Blockchain (the DRP
// sovereign Cosmos SDK L1 under chain/ in the Dr-Blockchain repository).
//
// Contract status (integration contract v0.1):
//
//   - The chain exposes CometBFT RPC (GET /health, GET /status) and a
//     gRPC-gateway REST query service for the evidence module
//     (GET /drp/evidence/{commitment_id}, GET /drp/evidence/params).
//   - The chain's Msg service (anchor_evidence, revoke_evidence) is wire-types
//     only: mutation handlers are disabled pending authorization rules. This
//     adapter therefore PLANS anchor commitments and prevents duplicates, but
//     never broadcasts transactions and never pretends an anchor succeeded.
//
// The protocol remains fully usable with chaindrp disabled: all verification
// logic lives in internal/verification and internal/crypto. Anchoring adds an
// independent verifiability layer for records that need it.
package chaindrp

import (
	"errors"
	"time"
)

// Network identifies a target Dr-Blockchain deployment.
type Network string

const (
	NetworkTestnet Network = "testnet"
	NetworkMainnet Network = "mainnet"
	NetworkCustom  Network = "custom"
)

// Default endpoints follow Dr-Blockchain's chain/README.md local defaults.
const (
	DefaultTestnetRPC  = "http://127.0.0.1:26657"
	DefaultTestnetREST = "http://127.0.0.1:1317"
)

// ErrDisabled is returned when an operation requires the chain but the
// adapter is not configured. Callers must treat it as "no blockchain
// configured", never as a verification failure.
var ErrDisabled = errors.New("chaindrp: blockchain integration is not enabled")

// NotSupportedError marks operations the chain does not yet implement. It is
// returned instead of silently faking success (for example transaction
// broadcasting while the chain's mutation handlers are disabled).
type NotSupportedError struct{ Reason string }

func (e *NotSupportedError) Error() string {
	return "chaindrp: not supported by current Dr-Blockchain: " + e.Reason
}

func NotSupported(reason string) error { return &NotSupportedError{Reason: reason} }

// Config configures the adapter. A zero Config means disabled; Dr-Protocol
// runs independently of the blockchain in that mode.
type Config struct {
	Enabled    bool
	Network    Network
	ChainID    string
	RPCBaseURL string
	RESTURL    string
	Timeout    time.Duration
	MaxRetries int
}

// TestnetConfig returns the documented local/testnet configuration.
func TestnetConfig(chainID string) Config {
	return Config{
		Enabled:    true,
		Network:    NetworkTestnet,
		ChainID:    chainID,
		RPCBaseURL: DefaultTestnetRPC,
		RESTURL:    DefaultTestnetREST,
		Timeout:    10 * time.Second,
		MaxRetries: 3,
	}
}

// MainnetConfig is a placeholder preset: no mainnet exists yet, so callers
// must supply explicit endpoints. This keeps mainnet opt-in and explicit.
func MainnetConfig(chainID, rpcURL, restURL string) Config {
	return Config{
		Enabled:    true,
		Network:    NetworkMainnet,
		ChainID:    chainID,
		RPCBaseURL: rpcURL,
		RESTURL:    restURL,
		Timeout:    15 * time.Second,
		MaxRetries: 5,
	}
}

func (c Config) validate() error {
	if !c.Enabled {
		return ErrDisabled
	}
	if c.RPCBaseURL == "" || c.RESTURL == "" {
		return errors.New("chaindrp: RPCBaseURL and RESTURL are required when enabled")
	}
	return nil
}

func (c Config) withDefaults() Config {
	if c.Timeout <= 0 {
		c.Timeout = 10 * time.Second
	}
	if c.MaxRetries < 0 {
		c.MaxRetries = 0
	}
	return c
}

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/Decentralized-Rights-Protocol/Dr-Protocol/internal/protocol"
	"github.com/Decentralized-Rights-Protocol/Dr-Protocol/internal/trust"
)

const usageText = `Usage:
  drp-proof-verify <proof.json> <trusted-keys.json>
  drp-proof-verify --watch <proof.json> <trusted-keys.json>

Verifies a proof against an independently provisioned DRP trusted-key bundle.
With --watch, re-verifies whenever the proof or the trust bundle changes
(key rotation becomes effective without restarting the verifier).`

func main() {
	args := os.Args[1:]
	watch := false
	if len(args) > 0 && args[0] == "--watch" {
		watch = true
		args = args[1:]
	}
	if len(args) != 2 || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(os.Stderr, usageText)
		if len(args) == 2 {
			os.Exit(0)
		}
		os.Exit(2)
	}
	proofPath, bundlePath := args[0], args[1]

	if !watch {
		if err := verifyOnce(proofPath, bundlePath); err != nil {
			fatal(err)
		}
		return
	}
	watchLoop(proofPath, bundlePath)
}

func verifyOnce(proofPath, bundlePath string) error {
	proof, err := loadProof(proofPath)
	if err != nil {
		return err
	}
	bundle, err := trust.LoadBundle(bundlePath)
	if err != nil {
		return err
	}
	return report(proof, bundle)
}

func watchLoop(proofPath, bundlePath string) {
	watcher, err := trust.NewWatcher(bundlePath)
	if err != nil {
		fatal(err)
	}
	var lastMod time.Time
	if info, statErr := os.Stat(proofPath); statErr == nil {
		lastMod = info.ModTime()
	}
	if err := verifyWith(watcher, proofPath); err != nil {
		fmt.Fprintln(os.Stderr, "drp-proof-verify:", err)
	}
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for range ticker.C {
		if bundleChanged, err := watcher.Reload(); err != nil {
			fmt.Fprintln(os.Stderr, "drp-proof-verify:", err)
		} else if bundleChanged {
			fmt.Println("trust bundle rotated; re-verifying")
			if err := verifyWith(watcher, proofPath); err != nil {
				fmt.Fprintln(os.Stderr, "drp-proof-verify:", err)
			}
			continue
		}
		if info, statErr := os.Stat(proofPath); statErr == nil && !info.ModTime().Equal(lastMod) {
			lastMod = info.ModTime()
			if err := verifyWith(watcher, proofPath); err != nil {
				fmt.Fprintln(os.Stderr, "drp-proof-verify:", err)
			}
		}
	}
}

func verifyWith(watcher *trust.Watcher, proofPath string) error {
	proof, err := loadProof(proofPath)
	if err != nil {
		return err
	}
	return report(proof, watcher.Current())
}

func loadProof(path string) (protocol.Proof, error) {
	var proof protocol.Proof
	proofBytes, err := os.ReadFile(path)
	if err != nil {
		return proof, err
	}
	if err := json.Unmarshal(proofBytes, &proof); err != nil {
		return proof, fmt.Errorf("decode proof: %w", err)
	}
	return proof, nil
}

func report(proof protocol.Proof, bundle trust.Bundle) error {
	if err := trust.VerifyProof(proof, bundle, time.Now().UTC()); err != nil {
		fmt.Printf("INVALID: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("VALID: proof %s signed by trusted node %s using %s (key %s)\n", proof.ID, proof.SignerID, proof.SignatureAlgorithm, proof.SignerKeyID)
	return nil
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "drp-proof-verify:", err)
	os.Exit(2)
}

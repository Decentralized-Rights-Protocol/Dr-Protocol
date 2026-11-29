package trust

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	drpcrypto "github.com/Decentralized-Rights-Protocol/Dr-Protocol/internal/crypto"
)

func writeTestBundle(t *testing.T, path string, keys []Key) {
	t.Helper()
	raw, err := json.Marshal(Bundle{Version: "1", Keys: keys})
	if err != nil {
		t.Fatalf("marshal bundle: %v", err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
}

func TestWatcherHotReload(t *testing.T) {
	s, err := drpcrypto.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "bundle.json")
	writeTestBundle(t, path, []Key{{SignerID: s.SignerID(), KeyID: s.KeyID(), Algorithm: s.Algorithm(), PublicKey: s.PublicKeyEncoded()}})

	watcher, err := NewWatcher(path)
	if err != nil {
		t.Fatalf("NewWatcher: %v", err)
	}
	if len(watcher.Current().Keys) != 1 || watcher.Current().Keys[0].SignerID != s.SignerID() {
		t.Fatalf("unexpected initial bundle: %+v", watcher.Current())
	}

	// Unchanged file: no reload, no error.
	changed, err := watcher.Reload()
	if err != nil || changed {
		t.Fatalf("unchanged reload: changed=%v err=%v", changed, err)
	}

	// Rotated bundle: revoked old key plus a second active key.
	rotation, err := drpcrypto.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	writeTestBundle(t, path, []Key{
		{SignerID: s.SignerID(), KeyID: s.KeyID(), Algorithm: s.Algorithm(), PublicKey: s.PublicKeyEncoded(), Revoked: true},
		{SignerID: rotation.SignerID(), KeyID: rotation.KeyID(), Algorithm: rotation.Algorithm(), PublicKey: rotation.PublicKeyEncoded()},
	})
	changed, err = watcher.Reload()
	if err != nil || !changed {
		t.Fatalf("rotated reload: changed=%v err=%v", changed, err)
	}
	current := watcher.Current()
	if len(current.Keys) != 2 || current.Keys[1].KeyID != rotation.KeyID() {
		t.Fatalf("unexpected rotated bundle: %+v", current)
	}

	// Proofs signed with the revoked key stop verifying after rotation.
	revokedProof := signedProof(t, s)
	if err := VerifyProof(revokedProof, current, time.Now().UTC()); err == nil {
		t.Fatal("proof signed with revoked key must fail after rotation")
	}
	// Proofs signed with the new key verify.
	activeProof := signedProof(t, rotation)
	if err := VerifyProof(activeProof, current, time.Now().UTC()); err != nil {
		t.Fatalf("proof signed with rotated-in key must verify: %v", err)
	}

	// Malformed rotation file: previous bundle stays active, error reported.
	if err := os.WriteFile(path, []byte(`{"version":"9","keys":[]}`), 0o600); err != nil {
		t.Fatalf("write malformed bundle: %v", err)
	}
	changed, err = watcher.Reload()
	if err == nil || changed {
		t.Fatalf("malformed bundle must be rejected: changed=%v err=%v", changed, err)
	}
	if len(watcher.Current().Keys) != 2 {
		t.Fatal("previous bundle must remain active after a rejected reload")
	}
}

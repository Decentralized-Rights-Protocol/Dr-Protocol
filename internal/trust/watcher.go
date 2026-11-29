package trust

import (
	"errors"
	"os"
	"sync"
	"time"
)

// Watcher keeps a trust bundle hot-reloadable for long-running processes.
// Reload validates the new bundle from disk first; on any error the previous
// bundle stays active, so a malformed rotation file can never leave the
// process without a usable trust anchor.
type Watcher struct {
	mu      sync.RWMutex
	path    string
	bundle  Bundle
	modTime time.Time
	size    int64
}

// NewWatcher loads the initial bundle from path.
func NewWatcher(path string) (*Watcher, error) {
	bundle, err := LoadBundle(path)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	return &Watcher{path: path, bundle: bundle, modTime: info.ModTime(), size: info.Size()}, nil
}

// Current returns the active bundle snapshot.
func (w *Watcher) Current() Bundle {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.bundle
}

// Reload swaps in a new bundle if the file changed. It reports whether the
// bundle changed. A failed load keeps the previous bundle and returns the
// error to the caller for logging/alerting.
func (w *Watcher) Reload() (bool, error) {
	info, err := os.Stat(w.path)
	if err != nil {
		return false, err
	}
	w.mu.RLock()
	unchanged := info.ModTime().Equal(w.modTime) && info.Size() == w.size
	w.mu.RUnlock()
	if unchanged {
		return false, nil
	}
	bundle, err := LoadBundle(w.path)
	if err != nil {
		return false, errors.New("trust bundle reload rejected, keeping previous bundle: " + err.Error())
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.bundle = bundle
	w.modTime = info.ModTime()
	w.size = info.Size()
	return true, nil
}

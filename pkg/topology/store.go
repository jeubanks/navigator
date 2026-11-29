package topology

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

// StateDir is where nav keeps its data (snapshots, projects, baselines): $XDG_STATE_HOME/navigator or
// ~/.local/state/navigator on Linux and macOS, %LocalAppData%\navigator on
// Windows. NAVIGATOR_STATE_DIR overrides it.
func StateDir() (string, error) {
	if d := os.Getenv("NAVIGATOR_STATE_DIR"); d != "" {
		return d, nil
	}
	if runtime.GOOS == "windows" {
		if d := os.Getenv("LocalAppData"); d != "" {
			return filepath.Join(d, "navigator"), nil
		}
		d, err := os.UserCacheDir() // %LocalAppData% too
		if err != nil {
			return "", err
		}
		return filepath.Join(d, "navigator"), nil
	}
	if d := os.Getenv("XDG_STATE_HOME"); d != "" {
		return filepath.Join(d, "navigator"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "state", "navigator"), nil
}

// Store keeps snapshots on disk, one directory per network under Dir.
// Each project site has its own store; the default one is DefaultStore.
type Store struct {
	// Dir holds <network>/<time>.json.
	Dir string
}

// DefaultStore is the store of the default project: <StateDir>/scans.
func DefaultStore() (Store, error) {
	d, err := StateDir()
	if err != nil {
		return Store{}, err
	}
	return Store{Dir: filepath.Join(d, "scans")}, nil
}

// ScanDir is the directory holding one network's snapshots.
func (st Store) ScanDir(network string) string {
	return filepath.Join(st.Dir, safeName(network))
}

// Save writes s as <Dir>/<network>/<time>.json and returns the path.
func (st Store) Save(s *Snapshot) (string, error) {
	if st.Dir == "" {
		return "", errors.New("snapshot store has no directory")
	}
	dir := st.ScanDir(s.Network)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, s.FinishedAt.UTC().Format(stampLayout)+".json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return "", err
	}
	return path, os.Rename(tmp, path)
}

// Load reads a snapshot file.
func Load(path string) (*Snapshot, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if s.Schema != Schema {
		return nil, fmt.Errorf("%s: schema %q, want %q", path, s.Schema, Schema)
	}
	return &s, nil
}

// ErrNoSnapshot is returned by Latest when a network has no saved snapshot.
var ErrNoSnapshot = errors.New("no saved snapshot")

// Latest returns the path of the newest saved snapshot of network.
func (st Store) Latest(network string) (string, error) {
	paths, err := st.List(network)
	if err != nil {
		return "", err
	}
	if len(paths) == 0 {
		return "", fmt.Errorf("%w for network %q (run nav discover or nav map --save first)", ErrNoSnapshot, network)
	}
	return paths[len(paths)-1], nil
}

// List returns the paths of network's saved snapshots, oldest first.
func (st Store) List(network string) ([]string, error) {
	if st.Dir == "" {
		return nil, nil
	}
	dir := st.ScanDir(network)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = filepath.Join(dir, n)
	}
	return out, nil
}

// Networks lists the networks that have a saved snapshot, by directory
// name.
func (st Store) Networks() ([]string, error) {
	entries, err := os.ReadDir(st.Dir)
	if errors.Is(err, os.ErrNotExist) || st.Dir == "" {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	slices.Sort(out)
	return out, nil
}

// Before returns the newest snapshot of network saved before t, or
// ErrNoSnapshot.
func (st Store) Before(network string, t time.Time) (string, error) {
	paths, err := st.List(network)
	if err != nil {
		return "", err
	}
	stamp := t.UTC().Format(stampLayout) + ".json"
	for i := len(paths) - 1; i >= 0; i-- {
		if filepath.Base(paths[i]) < stamp {
			return paths[i], nil
		}
	}
	return "", fmt.Errorf("%w for network %q before %s", ErrNoSnapshot, network, t.UTC().Format(time.RFC3339))
}

const stampLayout = "20060102T150405Z"

// safeName keeps a network name usable as a directory on every OS.
func safeName(s string) string {
	s = slug(s)
	if s == "device" || s == "" {
		return "default"
	}
	return s
}

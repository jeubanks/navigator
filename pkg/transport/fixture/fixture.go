// Package fixture provides a Transport that replays recorded command output,
// so modules can be tested without real hardware.
package fixture

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/jeubanks/navigator/pkg/transport"
)

// Transport replays canned results keyed by the exact command string.
type Transport struct {
	mu        sync.Mutex
	responses map[string]transport.Result
	calls     []string
}

// New returns a fixture transport with the given responses.
func New(responses map[string]transport.Result) *Transport {
	return &Transport{responses: responses}
}

// FromDir builds a fixture transport from a directory where each file maps
// a command to its stdout. files maps command to file name.
func FromDir(dir string, files map[string]string) (*Transport, error) {
	resp := make(map[string]transport.Result, len(files))
	for cmd, name := range files {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		resp[cmd] = transport.Result{Stdout: string(b)}
	}
	return New(resp), nil
}

// Run implements transport.Transport.
func (f *Transport) Run(ctx context.Context, cmd string) (transport.Result, error) {
	if err := ctx.Err(); err != nil {
		return transport.Result{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, cmd)
	r, ok := f.responses[cmd]
	if !ok {
		return transport.Result{}, fmt.Errorf("fixture: no response recorded for %q", cmd)
	}
	return r, nil
}

// Close implements transport.Transport.
func (f *Transport) Close() error { return nil }

// Calls returns the commands run so far, joined by newlines.
func (f *Transport) Calls() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.calls, "\n")
}

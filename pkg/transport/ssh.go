package transport

import (
	"context"
	"fmt"

	"github.com/jeubanks/navigator/pkg/inventory"
)

// DialSSH opens an SSH transport to the target.
//
// Planned: golang.org/x/crypto/ssh with SSH agent auth, known_hosts
// verification, credential references and per-target connection reuse.
func DialSSH(_ context.Context, t inventory.Target) (Transport, error) {
	return nil, fmt.Errorf("%s: ssh: %w (not implemented yet)", t.Name, ErrUnsupported)
}

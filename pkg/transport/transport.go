// Package transport defines how Navigator runs commands on a target.
package transport

import (
	"context"
	"errors"
	"fmt"

	"github.com/jeubanks/navigator/pkg/inventory"
)

// Result is the outcome of one command.
type Result struct {
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	ExitCode int    `json:"exit_code"`
}

// Transport runs commands on a single target.
type Transport interface {
	// Run executes cmd. A non-zero exit code is reported in Result, not as
	// an error; errors mean the command could not be run at all.
	Run(ctx context.Context, cmd string) (Result, error)
	Close() error
}

type noRetryKey struct{}

// WithoutRetry marks ctx so that commands run with it are never run a
// second time. SSH re-runs a command once when sshd closes its session
// without an exit status, which is safe for reads only: anything that
// changes the target, or must not run twice at once (the root collector
// script), runs with this.
func WithoutRetry(ctx context.Context) context.Context {
	return context.WithValue(ctx, noRetryKey{}, true)
}

// Retryable reports whether a command run with ctx may be repeated.
func Retryable(ctx context.Context) bool {
	no, _ := ctx.Value(noRetryKey{}).(bool)
	return !no
}

// Dialer opens a transport for a target.
type Dialer func(ctx context.Context, t inventory.Target) (Transport, error)

// ErrUnsupported is returned when a target's transport is not available.
var ErrUnsupported = errors.New("transport not supported")

// Dial opens the built-in transport named by the target. Each SSH target
// gets its own connection; use NewDialer to share an SSH pool.
func Dial(ctx context.Context, t inventory.Target) (Transport, error) {
	return dial(ctx, t, nil)
}

// NewDialer returns a Dialer for the built-in transports that takes SSH
// connections from pool. The caller closes pool when the run is over.
func NewDialer(pool *SSH) Dialer {
	return func(ctx context.Context, t inventory.Target) (Transport, error) {
		return dial(ctx, t, pool)
	}
}

func dial(ctx context.Context, t inventory.Target, pool *SSH) (Transport, error) {
	switch t.Transport {
	case "local", "":
		if t.Transport == "" && t.Address != "" && t.Address != "localhost" && t.Address != "local" {
			return nil, fmt.Errorf("%s: no transport set for remote address %q", t.Name, t.Address)
		}
		return Local{}, nil
	case "ssh":
		if pool != nil {
			return pool.Dial(ctx, t)
		}
		return DialSSH(ctx, t)
	default:
		return nil, fmt.Errorf("%s: %w: %q", t.Name, ErrUnsupported, t.Transport)
	}
}

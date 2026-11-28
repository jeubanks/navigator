// Package tui is Navigator's terminal UI. It is a front end like the CLI:
// everything it shows comes from the core packages through a Backend that
// the CLI implements, so the TUI holds no collection or check logic of its
// own. It only reads: it collects facts, runs checks and draws saved maps,
// and never changes a target.
package tui

import (
	"context"
	"errors"
	"sync"

	"github.com/jeubanks/navigator/pkg/engine"
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/topology"
)

// Backend runs the core operations for the TUI. Calls other than Modules
// come from a goroutine of their own, one at a time, so they may block on
// the network and on password prompts.
type Backend interface {
	// Collect gathers facts from the targets.
	Collect(ctx context.Context, targets []inventory.Target) ([]engine.Result, error)
	// Check runs the targets' health checks and, like nav check, adds the
	// topology checks from the network's latest saved snapshot. all says
	// the whole selection is being checked, so findings about devices
	// outside it are kept.
	Check(ctx context.Context, targets []inventory.Target, network string, all bool) ([]engine.Result, error)
	// Snapshot loads the network's latest saved map and its path. It
	// returns topology.ErrNoSnapshot when there is none.
	Snapshot(network string) (*topology.Snapshot, string, error)
	// MapChecks runs the topology checks on a snapshot.
	MapChecks(s *topology.Snapshot) []module.CheckResult
	// Modules names the modules that handle the target, with their
	// capabilities, such as "linux (collect, check, map)".
	Modules(t inventory.Target) []string
}

// Config is what the TUI shows and how it reaches the core.
type Config struct {
	Backend Backend
	// Targets is the selected part of the inventory.
	Targets []inventory.Target
	// InventoryPath is the inventory file, for the header. Empty means no
	// file was found and nav looks at this machine only.
	InventoryPath string
	// InventoryFlag is the -i value to repeat in CLI hints, if any.
	InventoryFlag string
	// Networks lists the network names with maps: "default" and the
	// inventory's discovery networks. Network is the one shown first.
	Networks []string
	Network  string
	// ASCII draws the map tree with ASCII only.
	ASCII bool
	// Scope names the project and site ("acme/hq"), or "default".
	Scope string
	// Drift lists and compares baselines for the Drift view; nil leaves
	// the view empty.
	Drift DriftBackend
	// Prompter carries password prompts from the backend to the TUI. Nil
	// means the backend never prompts.
	Prompter *Prompter
}

// ErrSetup is returned by Run when the user pressed w: the caller runs
// the nav init wizard, then may start the TUI again.
var ErrSetup = errors.New("open the setup wizard")

// ErrCancelled is returned to a password prompt the user dismissed, or
// that was still open when the TUI quit.
var ErrCancelled = errors.New("password prompt cancelled")

// Prompter hands password prompts from backend goroutines to the TUI,
// which shows them one at a time with the input hidden.
type Prompter struct {
	mu   sync.Mutex // one prompt at a time
	reqs chan promptRequest
	done chan struct{}
	once sync.Once
}

type promptRequest struct {
	label string
	reply chan promptReply
}

type promptReply struct {
	value string
	err   error
}

// NewPrompter returns a Prompter for one TUI session.
func NewPrompter() *Prompter {
	return &Prompter{reqs: make(chan promptRequest), done: make(chan struct{})}
}

// Ask shows label in the TUI and waits for the password. It returns
// ErrCancelled when the user dismisses the prompt or the TUI exits.
func (p *Prompter) Ask(label string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	req := promptRequest{label: label, reply: make(chan promptReply, 1)}
	select {
	case p.reqs <- req:
	case <-p.done:
		return "", ErrCancelled
	}
	select {
	case r := <-req.reply:
		return r.value, r.err
	case <-p.done:
		return "", ErrCancelled
	}
}

// close releases any waiting Ask once the TUI has exited.
func (p *Prompter) close() {
	if p != nil {
		p.once.Do(func() { close(p.done) })
	}
}

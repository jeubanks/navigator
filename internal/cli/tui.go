package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jeubanks/navigator/internal/tui"
	"github.com/jeubanks/navigator/pkg/drift"
	"github.com/jeubanks/navigator/pkg/engine"
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/topology"
)

// runTUI starts the TUI; a variable so tests can stop short of the
// terminal.
var runTUI = tui.Run

func newTUICmd(o *options) *cobra.Command {
	rf := &runFlags{}
	var network string
	var ascii bool
	cmd := &cobra.Command{
		Use:   "tui",
		Short: "Browse targets, facts, checks and the saved map in a terminal UI",
		Long: `The TUI browses the inventory (filter by name, address, group, kind or
key=value label), collects facts and runs checks on the selected target or
every listed one, and draws the latest saved map with its topology checks.
It only reads: collect and check are the same read-only operations as
nav collect and nav check, and the map view draws saved snapshots
(nav discover or nav map --save make them) without contacting anything.
Password prompts appear inside the TUI. The bottom line shows the nav
command for what is on screen.

Selection flags narrow the targets listed; -m, -k and -K apply to every
collect and check run from the TUI.`,
		Example: `  nav tui
  nav tui -g lab
  nav tui -i examples/inventory.yaml --network lab`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			stderr, log := cmd.ErrOrStderr(), o.log
			for {
				err := o.runTUIOnce(cmd, rf, network, ascii)
				if !errors.Is(err, tui.ErrSetup) {
					return err
				}
				// w in the TUI: the wizard gets the terminal, then the
				// TUI opens again on the site it set up or changed.
				o.prompt, o.stderr, o.log = nil, stderr, log
				sc, err := o.currentScope()
				if err != nil {
					return err
				}
				f := &initFlags{}
				if sc.Default() {
					err = o.runInit(cmd, f, "")
				} else {
					err = o.runEdit(cmd, f, sc.Project, sc.Site)
				}
				if err != nil && !errors.Is(err, errAborted) {
					return err
				}
				o.scope = nil
			}
		},
	}
	rf.register(cmd)
	cmd.Flags().StringVar(&network, "network", "default", "network whose saved map the Map view shows first")
	cmd.Flags().BoolVar(&ascii, "ascii", false, "draw the map tree with ASCII only")
	return cmd
}

// runTUIOnce loads the inventory and runs the TUI until it quits.
func (o *options) runTUIOnce(cmd *cobra.Command, rf *runFlags, network string, ascii bool) error {
	inv, targets, err := o.selectInventory(&rf.sel)
	if err != nil {
		return err
	}
	for _, m := range rf.modules {
		if _, ok := o.reg.Get(m); !ok {
			return fmt.Errorf("unknown module %q", m)
		}
	}
	path := o.inventoryFile()
	// The TUI owns the terminal: prompts go through it, and notes
	// and logs that would print over it are dropped (results
	// carry the errors).
	prompter := tui.NewPrompter()
	o.prompt = prompter.Ask
	o.stderr = io.Discard
	o.log = slog.New(slog.DiscardHandler)
	b := &tuiBackend{o: o, rf: rf, inv: inv, timeoutSet: cmd.Flags().Changed("timeout")}
	sc, err := o.currentScope()
	if err != nil {
		return err
	}
	return runTUI(cmd.Context(), tui.Config{
		Backend:       b,
		Targets:       targets,
		InventoryPath: path,
		InventoryFlag: o.inventoryPath,
		Networks:      networks(inv, network),
		Network:       network,
		ASCII:         ascii,
		Prompter:      prompter,
		Scope:         sc.Label(),
		Drift:         b,
	})
}

// networks lists "default", the inventory's discovery networks and any
// network with a saved map, with first among them.
func networks(inv *inventory.Inventory, first string) []string {
	seen := map[string]bool{"default": true, first: true}
	out := []string{first}
	if first != "default" {
		out = append(out, "default")
	}
	var more []string
	for n := range inv.Discovery.Networks {
		if !seen[n] {
			seen[n] = true
			more = append(more, n)
		}
	}
	sort.Strings(more)
	return append(out, more...)
}

// tuiBackend runs the TUI's operations through the same code as the CLI
// commands.
type tuiBackend struct {
	o          *options
	rf         *runFlags
	inv        *inventory.Inventory
	timeoutSet bool
}

func (b *tuiBackend) run(ctx context.Context, op engine.Operation, targets []inventory.Target) ([]engine.Result, error) {
	// execute may rewrite credentials for -k and -K, so it gets a copy.
	ts := append([]inventory.Target(nil), targets...)
	return b.o.executeCtx(ctx, b.timeoutSet, b.rf, b.inv, ts, op)
}

func (b *tuiBackend) Collect(ctx context.Context, targets []inventory.Target) ([]engine.Result, error) {
	return b.run(ctx, engine.OpCollect, targets)
}

func (b *tuiBackend) Check(ctx context.Context, targets []inventory.Target, network string, all bool) ([]engine.Result, error) {
	results, err := b.run(ctx, engine.OpCheck, targets)
	if err != nil {
		return nil, err
	}
	if len(b.rf.modules) > 0 {
		return results, nil // like nav check -m: no topology checks
	}
	names := make([]string, len(targets))
	for i, t := range targets {
		names[i] = t.Name
	}
	r, err := b.o.mapChecksForRun(network, names, all)
	if err != nil {
		return nil, err
	}
	if r != nil {
		results = append(results, *r)
	}
	return results, nil
}

func (b *tuiBackend) Snapshot(network string) (*topology.Snapshot, string, error) {
	st, err := b.o.store()
	if err != nil {
		return nil, "", err
	}
	path, err := st.Latest(network)
	if err != nil {
		return nil, "", err
	}
	s, err := topology.Load(path)
	if err != nil {
		return nil, "", err
	}
	return s, path, nil
}

// MapChecks runs the same checks as nav map check on the snapshot.
func (b *tuiBackend) MapChecks(s *topology.Snapshot) []module.CheckResult {
	return topologyChecks(s, nil)
}

func (b *tuiBackend) Modules(t inventory.Target) []string {
	var out []string
	for _, m := range b.o.reg.All() {
		if !m.Info().Supports(t) {
			continue
		}
		if len(b.rf.modules) > 0 && !slices.Contains(b.rf.modules, m.Info().Name) {
			continue
		}
		out = append(out, fmt.Sprintf("%s (%s)", m.Info().Name, strings.Join(module.Capabilities(m), ", ")))
	}
	return out
}

// Baselines lists the site's baselines, as nav baseline list does.
func (b *tuiBackend) Baselines() ([]*drift.Baseline, error) {
	sc, err := b.o.currentScope()
	if err != nil {
		return nil, err
	}
	return drift.Baselines(sc.BaselinesDir())
}

// Diff compares a baseline as nav diff does, over the TUI's -m, -k and -K.
func (b *tuiBackend) Diff(ctx context.Context, from, to string) (*drift.Report, error) {
	df := &diffFlags{run: *b.rf}
	return b.o.diff(ctx, b.timeoutSet, false, df, from, to)
}

// Package cli implements Navigator's Cobra command tree. Commands stay thin:
// parse flags, call the engine or inventory, and render the result.
package cli

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/output"
	"github.com/jeubanks/navigator/pkg/topology"
	"github.com/jeubanks/navigator/pkg/transport"
	"github.com/jeubanks/navigator/pkg/workspace"
)

// DefaultInventory is the inventory file used when none is given.
const DefaultInventory = "navigator.yaml"

// ExitError carries a process exit code out of a command.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("exit %d", e.Code)
	}
	return e.Err.Error()
}

func (e *ExitError) Unwrap() error { return e.Err }

// formatsAnnotation lists, comma separated, the -o formats a command
// accepts beyond table, json and yaml.
const formatsAnnotation = "nav/output-formats"

// errChecksFailed signals exit code 2 without printing an extra message.
var errChecksFailed = &ExitError{Code: 2}

type options struct {
	reg *module.Registry

	inventoryPath string
	outputFormat  string
	concurrency   int
	timeout       time.Duration
	verbose       bool

	knownHosts        []string
	sshConnectTimeout time.Duration

	// projectFlag, siteFlag and stateDir select where a run reads its
	// inventory and saves its data (see pkg/workspace).
	projectFlag string
	siteFlag    string
	stateDir    string
	ws          *workspace.Workspace
	scope       *workspace.Scope

	format output.Format
	log    *slog.Logger
	stderr io.Writer
	// prompt, when set, asks for passwords instead of the terminal (the
	// TUI sets it).
	prompt func(prompt string) (string, error)
}

// controllerOS is the OS nav runs on; a variable so tests can override it.
var controllerOS = runtime.GOOS

// NewRootCmd builds the command tree over reg.
func NewRootCmd(reg *module.Registry) *cobra.Command {
	o := &options{reg: reg}
	root := &cobra.Command{
		Use:           "nav",
		Short:         "Diagnose and configure Linux hosts, switches and clusters",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			if f := strings.ToLower(o.outputFormat); slices.Contains(strings.Split(cmd.Annotations[formatsAnnotation], ","), f) {
				o.format = output.Format(f) // a format only this command draws
			} else {
				f, err := output.ParseFormat(o.outputFormat)
				if err != nil {
					if extra := cmd.Annotations[formatsAnnotation]; extra != "" {
						return fmt.Errorf("unknown output format %q (want %s)", o.outputFormat, strings.ReplaceAll(extra, ",", ", "))
					}
					return err
				}
				o.format = f
			}
			o.stderr = cmd.ErrOrStderr()
			level := slog.LevelWarn
			if o.verbose {
				level = slog.LevelDebug
			}
			o.log = slog.New(slog.NewTextHandler(cmd.ErrOrStderr(), &slog.HandlerOptions{Level: level}))
			if noScope(cmd) {
				return nil
			}
			_, err := o.currentScope()
			return err
		},
	}
	pf := root.PersistentFlags()
	pf.StringVarP(&o.inventoryPath, "inventory", "i", "", "inventory file (default $NAVIGATOR_INVENTORY or ./"+DefaultInventory+")")
	pf.StringVarP(&o.outputFormat, "output", "o", "table", "output format: table, json, yaml (nav map also: text, dot, mermaid, csv)")
	pf.IntVar(&o.concurrency, "concurrency", 8, "maximum targets processed at once")
	pf.DurationVar(&o.timeout, "timeout", 30*time.Second, "per-target timeout")
	pf.BoolVarP(&o.verbose, "verbose", "v", false, "verbose logging to stderr")
	pf.StringSliceVar(&o.knownHosts, "known-hosts", nil, "SSH known_hosts files (default defaults.ssh.known_hosts, the project site's own known_hosts, or ~/.ssh/known_hosts)")
	pf.DurationVar(&o.sshConnectTimeout, "ssh-connect-timeout", 0, "SSH connect and handshake timeout (default 10s or defaults.ssh.connect_timeout)")
	pf.StringVar(&o.projectFlag, "project", "", "project (customer or engagement) to work in (default $NAVIGATOR_PROJECT or nav project use)")
	pf.StringVar(&o.siteFlag, "site", "", "site of the project (default $NAVIGATOR_SITE, the current site or the project's default site)")
	pf.StringVar(&o.stateDir, "state-dir", "", "where nav keeps projects, maps, runs and baselines (default $NAVIGATOR_STATE_DIR, ~/.local/state/navigator, or %LocalAppData%\\navigator on Windows)")

	root.AddCommand(
		newVersionCmd(o),
		newModulesCmd(o),
		newInventoryCmd(o),
		newRunCmd(o, "collect", "Collect facts from targets"),
		newRunCmd(o, "check", "Run health checks against targets"),
		newNTPCmd(o),
		newMapCmd(o),
		newDiscoverCmd(o),
		newScanCmd(o),
		newKeyringCmd(o),
		newTUICmd(o),
		newProjectCmd(o),
		newSiteCmd(o),
		newBaselineCmd(o),
		newDiffCmd(o),
		newRunsCmd(o),
		newKnownHostsCmd(o),
		newInitCmd(o),
		newCollectorCmd(o),
	)
	return root
}

// loadInventory resolves the inventory path: -i, $NAVIGATOR_INVENTORY, the
// selected project site's inventory, then ./navigator.yaml. With none of
// them and no project selected, it falls back to a single local host so
// the tool works out of the box. The fallback's platform is the
// controller's OS, so on macOS or Windows no Linux-only module claims it;
// there a note on stderr says that nav reads only Linux locally and how to
// add SSH targets. A project site without an inventory is an error.
func (o *options) loadInventory() (*inventory.Inventory, error) {
	path := o.inventoryFile()
	if path == "" {
		if sc, err := o.currentScope(); err == nil && !sc.Default() {
			return nil, fmt.Errorf("site %s has no inventory yet (%s); create it, run nav discover --range <cidr> --write, or nav site add --import <file>", sc.Label(), sc.Inventory)
		}
		if controllerOS != "linux" && o.stderr != nil {
			_, _ = fmt.Fprintf(o.stderr, "note: no inventory found, so nav is looking at this machine only. "+
				"nav reads only Linux locally, and this machine is %s. To inspect Linux hosts from here, "+
				"list them with transport: ssh in ./%s or pass -i (see examples/inventory.yaml).\n",
				controllerOS, DefaultInventory)
		}
		return &inventory.Inventory{Targets: []inventory.Target{{
			Name: "localhost", Kind: inventory.KindHost, Platform: controllerOS, Transport: "local",
		}}}, nil
	}
	inv, err := inventory.Load(path)
	if err != nil {
		return nil, err
	}
	if err := o.applyPolicy(inv); err != nil {
		return nil, err
	}
	return inv, nil
}

// applyPolicy enforces the selected project's policy on every target, above
// anything the inventory says: a target var the modules read and the
// inventory cannot override.
func (o *options) applyPolicy(inv *inventory.Inventory) error {
	sc, err := o.currentScope()
	if err != nil || sc.Default() {
		return nil //nolint:nilerr // no project, no policy
	}
	ws, err := o.workspace()
	if err != nil {
		return err
	}
	p, err := ws.Project(sc.Project)
	if err != nil {
		return err
	}
	if err := p.Policy.Validate(); err != nil {
		return fmt.Errorf("project %s: %w", p.Name, err)
	}
	for i := range inv.Targets {
		set := func(k string) {
			if inv.Targets[i].Vars == nil {
				inv.Targets[i].Vars = map[string]any{}
			}
			inv.Targets[i].Vars[k] = workspace.PolicyDeny
		}
		if p.Policy.CollectorPush == workspace.PolicyDeny {
			set("collector_policy")
		}
		if p.Policy.CollectorDownload == workspace.PolicyDeny {
			set("collector_download_policy")
		}
	}
	return nil
}

// inventoryFile is the inventory path nav reads, or "" when there is none
// (nav falls back to the built-in localhost in the default project).
func (o *options) inventoryFile() string {
	if path := o.explicitInventory(); path != "" {
		return path
	}
	path := o.newInventoryPath()
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	return path
}

// explicitInventory is the -i flag or $NAVIGATOR_INVENTORY.
func (o *options) explicitInventory() string {
	if o.inventoryPath != "" {
		return o.inventoryPath
	}
	return os.Getenv("NAVIGATOR_INVENTORY")
}

// newInventoryPath is where a new inventory goes (nav discover --write):
// the site's inventory in a project, else ./navigator.yaml.
func (o *options) newInventoryPath() string {
	if path := o.explicitInventory(); path != "" {
		return path
	}
	if sc, err := o.currentScope(); err == nil && !sc.Default() {
		return sc.Inventory
	}
	return DefaultInventory
}

// workspace is the state directory with every project.
func (o *options) workspace() (*workspace.Workspace, error) {
	if o.ws != nil {
		return o.ws, nil
	}
	root := o.stateDir
	if root == "" {
		var err error
		if root, err = topology.StateDir(); err != nil {
			return nil, fmt.Errorf("state directory: %w (set --state-dir or NAVIGATOR_STATE_DIR)", err)
		}
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	o.ws = &workspace.Workspace{Root: abs}
	return o.ws, nil
}

// currentScope resolves the project and site of this run once, and points
// keyring:<name> references at the project's own keyring service.
func (o *options) currentScope() (*workspace.Scope, error) {
	if o.scope != nil {
		return o.scope, nil
	}
	ws, err := o.workspace()
	if err != nil {
		return nil, err
	}
	sc, err := ws.Select(o.projectFlag, o.siteFlag)
	if err != nil {
		if errors.Is(err, workspace.ErrNotFound) {
			return nil, fmt.Errorf("%w; nav project list shows the projects, nav project use --none goes back to the default project", err)
		}
		return nil, err
	}
	o.scope = sc
	transport.UseKeyringService(sc.KeyringService)
	if !sc.Default() && o.explicitInventory() != "" && o.stderr != nil {
		_, _ = fmt.Fprintf(o.stderr, "note: reading inventory %s, but saving data to project site %s\n", o.explicitInventory(), sc.Label())
	}
	return sc, nil
}

// store is the selected site's snapshot store.
func (o *options) store() (topology.Store, error) {
	sc, err := o.currentScope()
	if err != nil {
		return topology.Store{}, err
	}
	return topology.Store{Dir: sc.ScansDir()}, nil
}

// noScopeAnnotation marks commands (and their subcommands) that work
// without resolving a project: they manage projects themselves.
const noScopeAnnotation = "nav/no-scope"

func noScope(cmd *cobra.Command) bool {
	for c := cmd; c != nil; c = c.Parent() {
		if c.Annotations[noScopeAnnotation] != "" || c.Name() == "help" || c.Name() == "completion" || c.Name() == "version" {
			return true
		}
	}
	return false
}

func (o *options) render(w io.Writer, v any) error {
	return output.Render(w, o.format, v)
}

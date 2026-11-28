// Package cli implements Navigator's Cobra command tree. Commands stay thin:
// parse flags, call the engine or inventory, and render the result.
package cli

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/output"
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
			return nil
		},
	}
	pf := root.PersistentFlags()
	pf.StringVarP(&o.inventoryPath, "inventory", "i", "", "inventory file (default $NAVIGATOR_INVENTORY or ./"+DefaultInventory+")")
	pf.StringVarP(&o.outputFormat, "output", "o", "table", "output format: table, json, yaml (nav map also: text, dot, mermaid, csv)")
	pf.IntVar(&o.concurrency, "concurrency", 8, "maximum targets processed at once")
	pf.DurationVar(&o.timeout, "timeout", 30*time.Second, "per-target timeout")
	pf.BoolVarP(&o.verbose, "verbose", "v", false, "verbose logging to stderr")
	pf.StringSliceVar(&o.knownHosts, "known-hosts", nil, "SSH known_hosts files (default ~/.ssh/known_hosts or defaults.ssh.known_hosts)")
	pf.DurationVar(&o.sshConnectTimeout, "ssh-connect-timeout", 0, "SSH connect and handshake timeout (default 10s or defaults.ssh.connect_timeout)")

	root.AddCommand(
		newVersionCmd(o),
		newModulesCmd(o),
		newInventoryCmd(o),
		newRunCmd(o, "collect", "Collect facts from targets"),
		newRunCmd(o, "check", "Run health checks against targets"),
		newMapCmd(o),
		newDiscoverCmd(o),
		newScanCmd(o),
		newKeyringCmd(o),
		newTUICmd(o),
	)
	return root
}

// loadInventory resolves the inventory path. With no flag, no env var and no
// ./navigator.yaml, it falls back to a single local host so the tool works
// out of the box. The fallback's platform is the controller's OS, so on
// macOS or Windows no Linux-only module claims it; there a note on stderr
// says that nav reads only Linux locally and how to add SSH targets.
func (o *options) loadInventory() (*inventory.Inventory, error) {
	path := o.inventoryPath
	if path == "" {
		path = os.Getenv("NAVIGATOR_INVENTORY")
	}
	if path == "" {
		if _, err := os.Stat(DefaultInventory); errors.Is(err, os.ErrNotExist) {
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
		path = DefaultInventory
	}
	return inventory.Load(path)
}

func (o *options) render(w io.Writer, v any) error {
	return output.Render(w, o.format, v)
}

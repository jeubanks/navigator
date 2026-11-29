package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jeubanks/navigator/internal/version"
	"github.com/jeubanks/navigator/pkg/engine"
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/output"
	"github.com/jeubanks/navigator/pkg/transport"
)

func newVersionCmd(o *options) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			v := version.Get()
			return o.render(cmd.OutOrStdout(), output.TableData{
				Head: []string{"version", "commit", "date"},
				Body: [][]string{{v.Version, v.Commit, v.Date}},
				Data: v,
			})
		},
	}
}

type moduleRow struct {
	module.Info  `yaml:",inline"`
	Capabilities []string `json:"capabilities" yaml:"capabilities"`
}

func newModulesCmd(o *options) *cobra.Command {
	cmd := &cobra.Command{Use: "modules", Short: "Inspect built-in modules"}
	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List registered modules and their capabilities",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var data []moduleRow
			var rows [][]string
			for _, m := range o.reg.All() {
				info, caps := m.Info(), module.Capabilities(m)
				data = append(data, moduleRow{Info: info, Capabilities: caps})
				kinds := make([]string, len(info.Kinds))
				for i, k := range info.Kinds {
					kinds[i] = string(k)
				}
				rows = append(rows, []string{info.Name, strings.Join(kinds, ","), strings.Join(info.Platforms, ","), strings.Join(caps, ","), info.Description})
			}
			return o.render(cmd.OutOrStdout(), output.TableData{
				Head: []string{"name", "kinds", "platforms", "capabilities", "description"},
				Body: rows,
				Data: data,
			})
		},
	})
	return cmd
}

type selectFlags struct {
	targets []string
	groups  []string
	labels  string
	kinds   []string
}

func (s *selectFlags) register(cmd *cobra.Command) {
	f := cmd.Flags()
	f.StringSliceVarP(&s.targets, "target", "t", nil, "target name (repeatable)")
	f.StringSliceVarP(&s.groups, "group", "g", nil, "group name (repeatable)")
	f.StringVarP(&s.labels, "selector", "l", "", "label selector, e.g. role=leaf,site=dc1")
	f.StringSliceVar(&s.kinds, "kind", nil, "target kind: host, switch, cluster")
}

func (s *selectFlags) selection() (inventory.Selection, error) {
	labels, err := inventory.ParseLabels(s.labels)
	if err != nil {
		return inventory.Selection{}, err
	}
	sel := inventory.Selection{Names: s.targets, Groups: s.groups, Labels: labels}
	for _, k := range s.kinds {
		kind := inventory.Kind(k)
		if !kind.Valid() {
			return sel, fmt.Errorf("invalid kind %q", k)
		}
		sel.Kinds = append(sel.Kinds, kind)
	}
	return sel, nil
}

func (o *options) selectTargets(s *selectFlags) ([]inventory.Target, error) {
	_, targets, err := o.selectInventory(s)
	return targets, err
}

func (o *options) selectInventory(s *selectFlags) (*inventory.Inventory, []inventory.Target, error) {
	inv, err := o.loadInventory()
	if err != nil {
		return nil, nil, err
	}
	sel, err := s.selection()
	if err != nil {
		return nil, nil, err
	}
	targets, err := inv.Select(sel)
	return inv, targets, err
}

// sshPool builds the SSH connection pool for a run from inventory defaults,
// with command-line flags taking precedence.
func (o *options) sshPool(inv *inventory.Inventory) *transport.SSH {
	d := inv.Defaults.SSH
	files, site := o.knownHostsFiles(inv)
	opts := transport.SSHOptions{
		KnownHosts:     files,
		Port:           d.Port,
		ConnectTimeout: d.ConnectTimeout,
		KeepAlive:      d.KeepAlive,
		MaxSessions:    d.MaxSessions,
		Prompt:         o.sshPrompt,
		SudoPrompt:     o.sudoPrompt,
	}
	if site != "" {
		// A new site has no file yet: start an empty one, so the first
		// connection reports an unknown host rather than a missing file.
		if _, err := os.Stat(site); errors.Is(err, os.ErrNotExist) {
			_ = transport.AppendKnownHostsLines(site, nil)
		}
		label := o.scope.Label()
		opts.AddHostHint = func(host, port string) string {
			hp := host
			if port != "" && port != "22" {
				hp = transport.HostPort(host, atoiOr(port, 22))
			}
			return fmt.Sprintf("trust it with: nav known-hosts add %s (site %s keeps its own known_hosts; nav known-hosts import copies keys from ~/.ssh/known_hosts)", hp, label)
		}
	}
	if o.sshConnectTimeout > 0 {
		opts.ConnectTimeout = o.sshConnectTimeout
	}
	return transport.NewSSH(opts)
}

// knownHostsFiles picks the known_hosts files for SSH: --known-hosts, then
// defaults.ssh.known_hosts, then in a project the site's own file (site is
// set then), else nil for ~/.ssh/known_hosts. A project site never reads
// ~/.ssh/known_hosts unless the site inventory lists it, because customers
// reuse the same private addresses.
func (o *options) knownHostsFiles(inv *inventory.Inventory) (files []string, site string) {
	switch {
	case len(o.knownHosts) > 0:
		return o.knownHosts, ""
	case len(inv.Defaults.SSH.KnownHosts) > 0:
		return inv.Defaults.SSH.KnownHosts, ""
	}
	if sc, err := o.currentScope(); err == nil && !sc.Default() {
		return []string{sc.KnownHostsFile()}, sc.KnownHostsFile()
	}
	return nil, ""
}

func atoiOr(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return def
}

func newInventoryCmd(o *options) *cobra.Command {
	cmd := &cobra.Command{Use: "inventory", Aliases: []string{"inv"}, Short: "Inspect the inventory"}
	sf := &selectFlags{}
	list := &cobra.Command{
		Use:   "list",
		Short: "List targets",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			targets, err := o.selectTargets(sf)
			if err != nil {
				return err
			}
			rows := make([][]string, 0, len(targets))
			for _, t := range targets {
				rows = append(rows, []string{t.Name, string(t.Kind), t.Platform, t.Address, t.Transport, strings.Join(t.Groups, ","), formatLabels(t.Labels)})
			}
			if targets == nil {
				targets = []inventory.Target{}
			}
			return o.render(cmd.OutOrStdout(), output.TableData{
				Head: []string{"name", "kind", "platform", "address", "transport", "groups", "labels"},
				Body: rows,
				Data: targets,
			})
		},
	}
	sf.register(list)
	cmd.AddCommand(list, newInventoryShowCmd(o), newInventoryAccessCmd(o))
	return cmd
}

// runFlags are the flags of every command that runs modules on targets.
type runFlags struct {
	sel            selectFlags
	modules        []string
	ask, askBecome bool
}

func (rf *runFlags) register(cmd *cobra.Command) {
	rf.sel.register(cmd)
	cmd.Flags().StringSliceVarP(&rf.modules, "module", "m", nil, "only run these modules (repeatable)")
	cmd.Flags().BoolVarP(&rf.ask, "ask-pass", "k", false, "prompt for SSH passwords and use password auth for every selected SSH target")
	cmd.Flags().BoolVarP(&rf.askBecome, "ask-become-pass", "K", false, "prompt for sudo passwords for every selected SSH target, and let modules use sudo")
}

// runEngine selects targets, asks for any passwords up front, and runs op
// on them. It returns the results and the selected targets.
func (o *options) runEngine(cmd *cobra.Command, rf *runFlags, op engine.Operation) ([]engine.Result, []inventory.Target, error) {
	inv, targets, err := o.selectInventory(&rf.sel)
	if err != nil {
		return nil, nil, err
	}
	results, err := o.execute(cmd, rf, inv, targets, op)
	return results, targets, err
}

// execute asks for any passwords up front and runs op on targets.
func (o *options) execute(cmd *cobra.Command, rf *runFlags, inv *inventory.Inventory, targets []inventory.Target, op engine.Operation) ([]engine.Result, error) {
	return o.executeCtx(cmd.Context(), cmd.Flags().Changed("timeout"), rf, inv, targets, op)
}

// executeCtx is execute without a command, for the TUI. timeoutSet says
// that --timeout was given, so it wins over defaults.timeout.
func (o *options) executeCtx(ctx context.Context, timeoutSet bool, rf *runFlags, inv *inventory.Inventory, targets []inventory.Target, op engine.Operation) ([]engine.Result, error) {
	for _, m := range rf.modules {
		if _, ok := o.reg.Get(m); !ok {
			return nil, fmt.Errorf("unknown module %q", m)
		}
	}
	timeout := o.timeout
	if !timeoutSet && inv.Defaults.Timeout > 0 {
		timeout = inv.Defaults.Timeout
	}
	if rf.ask {
		askPass(targets)
	}
	if rf.askBecome {
		askBecomePass(targets)
	}
	pool := o.sshPool(inv)
	defer func() { _ = pool.Close() }()
	// Ask for passwords before the concurrent run, one prompt per user
	// and host.
	if err := pool.PreparePasswords(targets); err != nil {
		return nil, err
	}
	secrets := o.secrets()
	if err := prepareSNMP(targets, secrets); err != nil {
		return nil, err
	}
	eng := engine.New(o.reg, engine.Options{
		Secrets:      secrets,
		Concurrency:  o.concurrency,
		Timeout:      timeout,
		ForceTimeout: timeoutSet,
		Modules:      rf.modules,
		Dialer:       transport.NewDialer(pool),
		Log:          o.log,
	})
	results := eng.Run(ctx, op, targets)
	if results == nil {
		results = []engine.Result{}
	}
	return results, nil
}

func newRunCmd(o *options, op, short string) *cobra.Command {
	rf := &runFlags{}
	var network string
	var noTopology, noNTP, save bool
	cmd := &cobra.Command{
		Use:   op,
		Short: short,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			started := time.Now().UTC()
			results, targets, err := o.runEngine(cmd, rf, engine.Operation(op))
			if err != nil {
				return err
			}
			if op == string(engine.OpCheck) && !noTopology && len(rf.modules) == 0 {
				names := make([]string, len(targets))
				for i, t := range targets {
					names[i] = t.Name
				}
				all := !rf.sel.any(cmd)
				r, err := o.mapChecksForRun(network, names, all)
				if err != nil {
					return err
				}
				if r != nil {
					results = append(results, *r)
				}
			}
			if op == string(engine.OpCheck) && !noNTP {
				if r := o.ntpFleet(results, targets); r != nil {
					results = append(results, *r)
				}
			}
			if op == string(engine.OpCheck) {
				results = append(results, o.joinChecks(results, targets, network)...)
			}
			var td output.TableData
			if op == string(engine.OpCheck) {
				td = checkTable(results)
			} else {
				td = collectTable(results)
			}
			if err := o.render(cmd.OutOrStdout(), td); err != nil {
				return err
			}
			if save {
				if err := o.saveRun(cmd.ErrOrStderr(), op, started, results); err != nil {
					return err
				}
			}
			if engine.Failed(results) {
				return errChecksFailed
			}
			return nil
		},
	}
	rf.register(cmd)
	cmd.Flags().BoolVar(&save, "save", false, "save the results in the site's runs, for nav diff latest and nav runs list")
	if op == string(engine.OpCheck) {
		cmd.Flags().StringVar(&network, "network", "default", "network whose latest saved snapshot feeds the topology checks")
		cmd.Flags().BoolVar(&noTopology, "no-topology", false, "leave out the topology checks (topology.*) from the latest saved snapshot")
		cmd.Flags().BoolVar(&noNTP, "no-ntp-fleet", false, "leave out the time checks across targets (ntp.*): clock skew, differing and unreachable time sources")
	}
	return cmd
}

// any reports whether a target selection flag was given.
func (s *selectFlags) any(cmd *cobra.Command) bool {
	for _, f := range []string{"target", "group", "selector", "kind"} {
		if cmd.Flags().Changed(f) {
			return true
		}
	}
	return false
}

func collectTable(results []engine.Result) output.TableData {
	var rows [][]string
	for _, r := range results {
		if r.Error != "" {
			rows = append(rows, []string{r.Target, dash(r.Module), "error", r.Error})
			continue
		}
		if r.Facts == nil {
			continue
		}
		for _, kv := range output.FlattenFacts(r.Facts.Data) {
			rows = append(rows, []string{r.Target, r.Module, kv[0], kv[1]})
		}
	}
	return output.TableData{Head: []string{"target", "module", "key", "value"}, Body: rows, Data: results}
}

func checkTable(results []engine.Result) output.TableData {
	var rows [][]string
	for _, r := range results {
		if r.Error != "" {
			rows = append(rows, []string{r.Target, dash(r.Module), "-", string(module.StatusError), r.Error})
		}
		for _, c := range r.Checks {
			rows = append(rows, []string{c.Target, c.Module, c.ID, string(c.Status), c.Message})
		}
	}
	return output.TableData{Head: []string{"target", "module", "check", "status", "message"}, Body: rows, Data: results}
}

func formatLabels(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + "=" + m[k]
	}
	return strings.Join(parts, ",")
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

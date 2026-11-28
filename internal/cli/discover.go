package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jeubanks/navigator/pkg/discovery"
	"github.com/jeubanks/navigator/pkg/engine"
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/output"
	"github.com/jeubanks/navigator/pkg/topology"
)

type discoverFlags struct {
	run     runFlags
	network string
	scope   []string
	depth   int
	root    string
	write   bool
	yes     bool
}

// discoverReport is what nav discover found, for -o json and yaml.
type discoverReport struct {
	Network     string                `json:"network" yaml:"network"`
	Snapshot    string                `json:"snapshot" yaml:"snapshot"`
	Scope       []string              `json:"scope" yaml:"scope"`
	Depth       int                   `json:"depth" yaml:"depth"`
	Mapped      []mappedTarget        `json:"mapped" yaml:"mapped"`
	Devices     int                   `json:"devices" yaml:"devices"`
	Links       int                   `json:"links" yaml:"links"`
	Proposals   []discovery.Proposal  `json:"proposals" yaml:"proposals"`
	Unsupported []discovery.Candidate `json:"unsupported,omitempty" yaml:"unsupported,omitempty"`
	OutOfScope  int                   `json:"out_of_scope" yaml:"out_of_scope"`
	Ignored     int                   `json:"ignored,omitempty" yaml:"ignored,omitempty"`
	Checks      map[string]int        `json:"checks" yaml:"checks"`
	Warnings    []string              `json:"warnings,omitempty" yaml:"warnings,omitempty"`
	Written     int                   `json:"written,omitempty" yaml:"written,omitempty"`
}

type mappedTarget struct {
	Name  string `json:"name" yaml:"name"`
	Round int    `json:"round" yaml:"round"`
	// New is true for a device that is not in the inventory, mapped with
	// a discovery credential.
	New bool `json:"new,omitempty" yaml:"new,omitempty"`
}

func newDiscoverCmd(o *options) *cobra.Command {
	df := &discoverFlags{}
	cmd := &cobra.Command{
		Use:   "discover",
		Short: "Map the inventory, follow neighbours within a scope, save the map and propose new targets",
		Long: `Discover maps the selected targets (all by default), then follows their
LLDP, CDP and MNDP neighbours: a neighbour that is an inventory target is
mapped too, up to --depth hops. A neighbour nav has a module for (RouterOS,
Linux) that is not in the inventory becomes a proposal; nav logs in to it
only when discovery.credentials in the inventory lists a credential for its
platform. Everything else stays on the map only.

--scope (or discovery.networks.<name>.scope, else the subnets of the mapped
devices) is a hard boundary: nav never contacts an address outside it, and
says how many neighbours it skipped. discovery.ignore is never contacted or
proposed. Everything is read-only.

The map is saved as the network's latest snapshot, which nav map, nav map
check and nav check then use without contacting anything. --write adds the
proposals to the inventory file after showing them and asking (--yes skips
the question); the rest of the file is left as it is.`,
		Example: `  nav discover
  nav discover -t switch1 --scope 10.0.10.0/24 --depth 2
  nav discover --write
  nav discover -o json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return o.runDiscover(cmd, df)
		},
	}
	df.run.register(cmd)
	f := cmd.Flags()
	f.StringVar(&df.network, "network", "default", "network name: files the snapshot and picks discovery.networks.<name>")
	f.StringSliceVar(&df.scope, "scope", nil, "CIDRs crawl may contact (repeatable; default: discovery.networks.<name>.scope, else the mapped devices' subnets)")
	f.IntVar(&df.depth, "depth", 3, "neighbour hops to follow from the selected targets (0 maps them only)")
	f.StringVar(&df.root, "root", "", "device the map's tree starts from (default: the default gateway)")
	f.BoolVar(&df.write, "write", false, "add the proposed targets to the inventory file")
	f.BoolVarP(&df.yes, "yes", "y", false, "with --write, do not ask before writing")
	return cmd
}

func (o *options) runDiscover(cmd *cobra.Command, df *discoverFlags) error {
	started := time.Now().UTC()
	inv, seeds, err := o.selectInventory(&df.run.sel)
	if err != nil {
		return err
	}
	if len(seeds) == 0 {
		return errors.New("no targets selected")
	}
	netCfg := inv.Discovery.Networks[df.network]
	depth := df.depth
	if !cmd.Flags().Changed("depth") && netCfg.Depth > 0 {
		depth = netCfg.Depth
	}
	scopeArgs := df.scope
	if len(scopeArgs) == 0 {
		scopeArgs = netCfg.Scope
	}
	scope, err := discovery.ParseScope(scopeArgs)
	if err != nil {
		return fmt.Errorf("--scope: %w", err)
	}
	ignore, err := discovery.ParseScope(inv.Discovery.Ignore)
	if err != nil {
		return err
	}
	planner := &discovery.Planner{
		Inventory: inv, Scope: scope, Ignore: ignore, Mapped: map[string]bool{},
		Network: df.network, Date: started.Local().Format("2006-01-02"),
	}
	rep := &discoverReport{Network: df.network, Depth: depth, Checks: map[string]int{}}

	var obs []*topology.Observations
	var warns []string
	failedAny := false
	queue := make([]discovery.Next, len(seeds))
	for i, t := range seeds {
		queue[i] = discovery.Next{Target: t}
	}
	var newMapped []discovery.Proposal
	var notMapped []discovery.Proposal // a discovery credential was tried and failed
	for round := 0; len(queue) > 0; round++ {
		var known, fresh []discovery.Next
		for _, n := range queue {
			planner.Mapped[n.Target.Name] = true
			if n.Candidate == nil {
				known = append(known, n)
			} else {
				fresh = append(fresh, n)
			}
		}
		if len(known) > 0 {
			ts := make([]inventory.Target, len(known))
			for i, n := range known {
				ts[i] = n.Target
			}
			results, err := o.execute(cmd, &df.run, inv, ts, engine.OpMap)
			if err != nil {
				return err
			}
			got, w, failed := observations(results, ts)
			obs, warns, failedAny = append(obs, got...), append(warns, w...), failedAny || failed
			for _, t := range ts {
				rep.Mapped = append(rep.Mapped, mappedTarget{Name: t.Name, Round: round})
			}
		}
		if len(fresh) > 0 {
			ok, bad, got := o.tryLogins(cmd, df, inv, fresh)
			obs = append(obs, got...)
			for _, p := range ok {
				rep.Mapped = append(rep.Mapped, mappedTarget{Name: p.Target.Name, Round: round, New: true})
			}
			newMapped = append(newMapped, ok...)
			notMapped = append(notMapped, bad...)
		}
		if len(obs) > 0 && len(planner.Scope) == 0 {
			planner.Scope = discovery.Connected(obs)
		}
		if round >= depth {
			break
		}
		queue = nil
		for _, n := range planner.Plan(discovery.Neighbors(obs)).Next {
			if !planner.Mapped[n.Target.Name] {
				queue = append(queue, n)
			}
		}
	}
	if len(obs) == 0 {
		if len(warns) == 0 {
			return errors.New("no target could be mapped")
		}
		return fmt.Errorf("no target could be mapped:\n  %s", strings.Join(warns, "\n  "))
	}

	// What is left: proposals, neighbours with no module, and what lies
	// beyond the scope or the depth.
	final := planner.Plan(discovery.Neighbors(obs))
	rep.Proposals = append(rep.Proposals, newMapped...)
	rep.Proposals = append(rep.Proposals, notMapped...)
	for _, p := range final.Proposals {
		if !slices.ContainsFunc(rep.Proposals, func(x discovery.Proposal) bool { return x.Target.Name == p.Target.Name }) {
			rep.Proposals = append(rep.Proposals, p)
		}
	}
	for _, n := range final.Next {
		if planner.Mapped[n.Target.Name] {
			continue
		}
		if n.Candidate != nil {
			rep.Proposals = append(rep.Proposals, discovery.Proposal{Target: n.Target, Candidate: *n.Candidate, Reason: fmt.Sprintf("beyond --depth %d", depth)})
		} else {
			warns = append(warns, fmt.Sprintf("%s is a neighbour beyond --depth %d; not mapped", n.Target.Name, depth))
		}
	}
	rep.Unsupported, rep.OutOfScope, rep.Ignored = final.Unsupported, final.OutOfScope, final.Ignored
	rep.Scope = strings.Split(planner.Scope.String(), ", ")

	s := topology.Build(obs, topology.BuildOptions{Network: df.network, Root: df.root, StartedAt: started, Warnings: warns})
	path, err := topology.Save(s)
	if err != nil {
		return fmt.Errorf("save snapshot: %w", err)
	}
	rep.Snapshot, rep.Devices, rep.Links, rep.Warnings = path, len(s.Devices), len(s.Links), s.Warnings
	for _, c := range topologyChecks(s, nil) {
		rep.Checks[string(c.Status)]++
	}

	if df.write {
		n, err := o.writeProposals(cmd, df, rep.Proposals)
		if err != nil {
			return err
		}
		rep.Written = n
	}
	if err := o.printDiscover(cmd, rep); err != nil {
		return err
	}
	if failedAny {
		return errChecksFailed
	}
	return nil
}

// tryLogins maps new devices with each discovery credential in turn until
// one works. It returns the devices mapped, the ones no credential opened
// and their observations.
func (o *options) tryLogins(cmd *cobra.Command, df *discoverFlags, inv *inventory.Inventory, fresh []discovery.Next) (ok, bad []discovery.Proposal, obs []*topology.Observations) {
	left := fresh
	lastErr := map[string]string{}
	for li := 0; len(left) > 0; li++ {
		var batch []inventory.Target
		var rest []discovery.Next
		for _, n := range left {
			if li >= len(n.Logins) {
				bad = append(bad, discovery.Proposal{Target: n.Target, Candidate: *n.Candidate,
					Reason: "no discovery credential worked: " + lastErr[n.Target.Name]})
				continue
			}
			rest = append(rest, n)
			batch = append(batch, withLogin(n.Target, n.Logins[li], inv.Defaults))
		}
		left = rest
		if len(batch) == 0 {
			break
		}
		results, err := o.execute(cmd, &df.run, inv, batch, engine.OpMap)
		if err != nil {
			lastErr["*"] = err.Error()
			for _, n := range left {
				lastErr[n.Target.Name] = err.Error()
			}
			continue
		}
		done := map[string]*topology.Observations{}
		for _, r := range results {
			if r.Error != "" {
				lastErr[r.Target] = r.Error
				continue
			}
			if r.Observations != nil {
				done[r.Target] = r.Observations
			}
		}
		var still []discovery.Next
		for i, n := range left {
			if got := done[n.Target.Name]; got != nil {
				obs = append(obs, got)
				t := batch[i]
				t.Labels = n.Target.Labels
				ok = append(ok, discovery.Proposal{Target: t, Candidate: *n.Candidate, Mapped: true})
				continue
			}
			if _, seen := lastErr[n.Target.Name]; !seen {
				lastErr[n.Target.Name] = "no module could map it"
			}
			still = append(still, n)
		}
		left = still
	}
	return ok, bad, obs
}

// withLogin fills a proposed target's login from a discovery credential
// and the inventory defaults.
func withLogin(t inventory.Target, l inventory.Login, d inventory.Defaults) inventory.Target {
	t.Transport = first(l.Transport, first(d.Transport, "ssh"))
	t.User = first(l.User, d.User)
	t.Credentials = l.Credentials
	return t
}

func first(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (o *options) printDiscover(cmd *cobra.Command, rep *discoverReport) error {
	w := cmd.OutOrStdout()
	if o.format != output.Table {
		return o.render(w, rep)
	}
	var names []string
	for _, m := range rep.Mapped {
		n := m.Name
		if m.New {
			n += " (new)"
		}
		if m.Round > 0 {
			n += fmt.Sprintf(" [hop %d]", m.Round)
		}
		names = append(names, n)
	}
	_, _ = fmt.Fprintf(w, "%s: %d devices, %d links from %s\n", rep.Network, rep.Devices, rep.Links, strings.Join(names, ", "))
	_, _ = fmt.Fprintf(w, "scope %s, depth %d", strings.Join(rep.Scope, ", "), rep.Depth)
	if rep.OutOfScope > 0 {
		_, _ = fmt.Fprintf(w, "; %d neighbour(s) outside the scope left alone", rep.OutOfScope)
	}
	if rep.Ignored > 0 {
		_, _ = fmt.Fprintf(w, "; %d ignored", rep.Ignored)
	}
	_, _ = fmt.Fprintf(w, "\nsaved %s\n", rep.Snapshot)
	var cs []string
	for _, st := range []module.Status{module.StatusFail, module.StatusWarn, module.StatusPass, module.StatusSkip} {
		if n := rep.Checks[string(st)]; n > 0 {
			cs = append(cs, fmt.Sprintf("%d %s", n, st))
		}
	}
	_, _ = fmt.Fprintf(w, "topology checks: %s (nav map check lists them)\n", strings.Join(cs, ", "))
	if len(rep.Unsupported) > 0 {
		var us []string
		for _, c := range rep.Unsupported {
			u := c.Name
			if c.Vendor != "" {
				u += " (" + c.Vendor + ")"
			}
			us = append(us, u)
		}
		_, _ = fmt.Fprintf(w, "no module for %s: on the map only\n", strings.Join(us, ", "))
	}
	for _, warn := range rep.Warnings {
		_, _ = fmt.Fprintf(w, "warning: %s\n", warn)
	}
	if len(rep.Proposals) == 0 {
		_, _ = fmt.Fprintln(w, "no new targets to propose")
		return nil
	}
	_, _ = fmt.Fprintln(w)
	rows := make([][]string, 0, len(rep.Proposals))
	for _, p := range rep.Proposals {
		status := "mapped with " + p.Target.Credentials
		if !p.Mapped {
			status = p.Reason
		}
		what := strings.TrimSpace(p.Candidate.Vendor + " " + p.Candidate.Model)
		rows = append(rows, []string{p.Target.Name, string(p.Target.Kind), p.Target.Platform, dash(p.Target.Address), dash(what), strings.Join(p.Candidate.SeenBy, ", "), status})
	}
	if err := o.render(w, output.TableData{Head: []string{"proposed", "kind", "platform", "address", "device", "seen by", "status"}, Body: rows, Data: rep}); err != nil {
		return err
	}
	switch {
	case rep.Written > 0:
		_, _ = fmt.Fprintf(w, "\nadded %d target(s) to %s\n", rep.Written, o.inventoryFile())
	default:
		_, _ = fmt.Fprintln(w, "\nnav discover --write adds them to the inventory")
	}
	return nil
}

// inventoryFile is the inventory path nav reads, or "" when it fell back
// to the built-in localhost.
func (o *options) inventoryFile() string {
	path := o.inventoryPath
	if path == "" {
		path = os.Getenv("NAVIGATOR_INVENTORY")
	}
	if path == "" {
		if _, err := os.Stat(DefaultInventory); err != nil {
			return ""
		}
		path = DefaultInventory
	}
	return path
}

// writeProposals adds the proposals that have an address to the inventory
// file, after showing them and asking unless --yes.
func (o *options) writeProposals(cmd *cobra.Command, df *discoverFlags, props []discovery.Proposal) (int, error) {
	var add []inventory.Target
	var comments [][]string
	for _, p := range props {
		if p.Target.Address == "" {
			continue
		}
		what := strings.TrimSpace(p.Candidate.Vendor + " " + p.Candidate.Model)
		c := fmt.Sprintf("Added by nav discover on %s", p.Target.Labels["discovered.at"])
		if what != "" {
			c += ": " + what
		}
		c += ", seen by " + strings.Join(p.Candidate.SeenBy, ", ")
		add = append(add, p.Target)
		comments = append(comments, []string{c})
	}
	if len(add) == 0 {
		return 0, nil
	}
	path := o.inventoryFile()
	if path == "" {
		return 0, fmt.Errorf("--write: no inventory file (create ./%s or pass -i)", DefaultInventory)
	}
	src, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	out, err := inventory.AppendTargets(src, add, comments)
	if err != nil {
		return 0, fmt.Errorf("--write: %w", err)
	}
	errw := cmd.ErrOrStderr()
	_, _ = fmt.Fprintf(errw, "adding to %s:\n", path)
	pre := commonPrefix(src, out)
	suf := min(commonSuffix(src, out), len(out)-pre)
	for _, l := range strings.Split(strings.TrimRight(string(out[pre:len(out)-suf]), "\n"), "\n") {
		_, _ = fmt.Fprintf(errw, "+ %s\n", l)
	}
	if !df.yes {
		_, _ = fmt.Fprintf(errw, "add %d target(s) to %s? [y/N] ", len(add), path)
		ans, err := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
			_, _ = fmt.Fprintln(errw, "not written")
			return 0, nil
		}
	}
	mode := os.FileMode(0o600)
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
	}
	tmp := path + ".nav-tmp"
	if err := os.WriteFile(tmp, out, mode); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return 0, err
	}
	return len(add), nil
}

func commonPrefix(a, b []byte) int {
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}
	// Back to the start of the line.
	for n > 0 && b[n-1] != '\n' {
		n--
	}
	return n
}

func commonSuffix(a, b []byte) int {
	n := 0
	for n < len(a) && n < len(b) && a[len(a)-1-n] == b[len(b)-1-n] {
		n++
	}
	for n > 0 && b[len(b)-n] != '\n' {
		n--
	}
	return n
}

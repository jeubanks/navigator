package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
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
	ranges  []string
	sweep   sweepFlags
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
	// Created is set when --write started a new inventory file.
	Created string        `json:"created,omitempty" yaml:"created,omitempty"`
	Sweep   *sweepSummary `json:"sweep,omitempty" yaml:"sweep,omitempty"`
}

// sweepSummary is what the sweep before the crawl did.
type sweepSummary struct {
	Ranges    []string `json:"ranges" yaml:"ranges"`
	Addresses int      `json:"addresses" yaml:"addresses"`
	Hosts     int      `json:"hosts" yaml:"hosts"`
	Probes    int      `json:"probes" yaml:"probes"`
	Timing    string   `json:"timing" yaml:"timing"`
	Gateway   string   `json:"gateway,omitempty" yaml:"gateway,omitempty"`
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
		Short: "Sweep ranges, map the inventory, follow neighbours within a scope, save the map and propose new targets",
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
the question); the rest of the file is left as it is.

--range (or discovery.networks.<name>.ranges) first sweeps address ranges
without credentials, as nav scan does: a CIDR, a dash range, an address,
or auto for this machine's own subnets. Hosts it finds go on the map, and
the ones nav has a module for (RouterOS from MNDP, its SSH greeting, SNMP
or Winbox; Linux from OpenSSH or net-snmp; switches and routers that
answer SNMP) are crawl candidates like neighbours: mapped when they are
inventory targets or a discovery credential opens them, else proposed.
The swept ranges join the scope. SNMP is only sent with a community from
--snmp or discovery.credentials.snmp.

With no inventory file and no --range, nav discover sweeps this machine's
subnet when it has only one; on several networks it lists them and asks
for --range (a CIDR, or auto:<interface>). --write starts a new navigator.yaml that lists every option
(the unused ones commented out) with the proposals as its targets.`,
		Example: `  nav discover
  nav discover -t switch1 --scope 10.0.10.0/24 --depth 2
  nav discover --range 10.0.10.0/24 --timing cautious
  nav discover --range auto --write        # no inventory yet: start one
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
	f.StringSliceVar(&df.scope, "scope", nil, "CIDRs crawl may contact (repeatable; default: discovery.networks.<name>.scope, else the swept ranges and the mapped devices' subnets)")
	f.StringSliceVar(&df.ranges, "range", nil, "sweep these first: CIDR, dash range, address, auto or auto:<interface> (repeatable; default: discovery.networks.<name>.ranges, or auto with no inventory and one local subnet)")
	f.IntVar(&df.depth, "depth", 3, "neighbour hops to follow from the selected targets (0 maps them only)")
	f.StringVar(&df.root, "root", "", "device the map's tree starts from (default: the default gateway)")
	f.BoolVar(&df.write, "write", false, "add the proposed targets to the inventory file")
	f.BoolVarP(&df.yes, "yes", "y", false, "do not ask before writing (--write) or before sweeping more than 4096 addresses")
	df.sweep.register(cmd, false)
	return cmd
}

func (o *options) runDiscover(cmd *cobra.Command, df *discoverFlags) error {
	started := time.Now().UTC()
	inv, exists, err := o.loadInventoryOrEmpty()
	if err != nil {
		return err
	}
	netCfg := inv.Discovery.Networks[df.network]
	rangeSpecs := df.ranges
	if len(rangeSpecs) == 0 {
		rangeSpecs = netCfg.Ranges
	}
	var seeds []inventory.Target
	switch {
	case exists:
		sel, err := df.run.sel.selection()
		if err != nil {
			return err
		}
		if seeds, err = inv.Select(sel); err != nil {
			return err
		}
	case df.run.sel.any(cmd):
		return fmt.Errorf("no inventory file (./%s or -i): -t, -g, -l and --kind select nothing; use --range", DefaultInventory)
	}
	if !exists && len(rangeSpecs) == 0 {
		// With one local subnet there is only one place to look. With
		// several, which network to sweep is the user's call.
		nets, _ := sweepLocalNets()
		nets = discovery.UniqueNets(nets)
		switch len(nets) {
		case 0:
			return fmt.Errorf("no inventory (./%s or -i) and no local IPv4 subnet to sweep; pass --range <cidr>", DefaultInventory)
		case 1:
			rangeSpecs = []string{"auto"}
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "no inventory (./%s): sweeping this machine's subnet %s on %s (--range auto); pass --range to choose\n", DefaultInventory, nets[0].Prefix, nets[0].Interface)
		default:
			var ls []string
			for _, n := range nets {
				ls = append(ls, fmt.Sprintf("  --range %s   (or --range auto:%s)", n.Prefix, n.Interface))
			}
			return fmt.Errorf("no inventory (./%s or -i), and this machine is on %d networks; pick what to sweep:\n%s\n  --range auto sweeps all of them", DefaultInventory, len(nets), strings.Join(ls, "\n"))
		}
	}
	if len(seeds) == 0 && len(rangeSpecs) == 0 {
		return errors.New("no targets selected")
	}
	if len(df.sweep.snmp) > 0 {
		if inv.Discovery.Credentials == nil {
			inv.Discovery.Credentials = map[string][]inventory.Login{}
		}
		for _, r := range df.sweep.snmp {
			inv.Discovery.Credentials["snmp"] = append(inv.Discovery.Credentials["snmp"], inventory.Login{Credentials: r})
		}
	}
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

	// The sweep comes first: what it finds seeds round 0.
	var swept []discovery.Host
	var sweepScope discovery.Scope
	var plan *sweepPlan
	if len(rangeSpecs) > 0 {
		plan, err = o.planSweep(cmd.Context(), &df.sweep, rangeSpecs, netCfg.Timing, scope, ignore, snmpRefs(nil, inv), o.secrets())
		if err != nil {
			return err
		}
		if err := plan.confirm(cmd, df.yes); err != nil {
			return err
		}
		res, err := o.runSweep(cmd, plan)
		if err != nil {
			return err
		}
		swept, warns = res.Hosts, append(warns, res.Warnings...)
		sweepScope = discovery.Prefixes(plan.ranges)
		rep.Sweep = &sweepSummary{Ranges: strings.Split(plan.rangesText(), ", "), Addresses: res.Addresses, Hosts: len(res.Hosts), Probes: res.Probes, Timing: res.Timing, Gateway: res.Gateway}
		if len(scope) == 0 {
			planner.Scope = sweepScope
		}
	}
	local := sweepLocalAddr()
	candidates := func() []discovery.Candidate {
		all := discovery.MergeCandidates(discovery.Neighbors(obs), discovery.Candidates(swept, obs))
		// A neighbour that is this machine (a switch hears it over LLDP)
		// is not proposed either.
		return slices.DeleteFunc(all, func(c discovery.Candidate) bool {
			return slices.ContainsFunc(c.Addresses, func(a string) bool {
				ip, err := netip.ParseAddr(a)
				return err == nil && local[ip] && !ip.IsLoopback()
			})
		})
	}

	queue := make([]discovery.Next, len(seeds))
	for i, t := range seeds {
		queue[i] = discovery.Next{Target: t}
	}
	if len(swept) > 0 {
		for _, n := range planner.Plan(discovery.Candidates(swept, nil)).Next {
			if !slices.ContainsFunc(queue, func(q discovery.Next) bool { return q.Target.Name == n.Target.Name }) {
				queue = append(queue, n)
			}
		}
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
		if len(scope) == 0 {
			planner.Scope = union(sweepScope, discovery.Connected(obs))
		}
		if round >= depth {
			break
		}
		queue = nil
		for _, n := range planner.Plan(candidates()).Next {
			if !planner.Mapped[n.Target.Name] {
				queue = append(queue, n)
			}
		}
	}
	if len(obs) == 0 && plan == nil {
		if len(warns) == 0 {
			return errors.New("no target could be mapped")
		}
		return fmt.Errorf("no target could be mapped:\n  %s", strings.Join(warns, "\n  "))
	}

	// What is left: proposals, neighbours with no module, and what lies
	// beyond the scope or the depth.
	final := planner.Plan(candidates())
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

	bo := topology.BuildOptions{Network: df.network, Root: df.root, StartedAt: started, Warnings: warns}
	if plan != nil {
		bo.Hosts = discovery.SweptHosts(swept, plan.gatewayText(), plan.localVia())
		bo.Gateway = plan.gatewayText()
	}
	s := topology.Build(obs, bo)
	path, err := topology.Save(s)
	if err != nil {
		return fmt.Errorf("save snapshot: %w", err)
	}
	rep.Snapshot, rep.Devices, rep.Links, rep.Warnings = path, len(s.Devices), len(s.Links), s.Warnings
	for _, c := range topologyChecks(s, nil) {
		rep.Checks[string(c.Status)]++
	}

	if df.write {
		var so *inventory.StarterOptions
		if !exists {
			so = &inventory.StarterOptions{Network: df.network, Scope: strings.Split(planner.Scope.String(), ", "), Ranges: rangeSpecs, Timing: netCfg.Timing, Date: planner.Date}
			if len(planner.Scope) == 0 {
				so.Scope = nil
			}
			if df.sweep.timing != "" {
				so.Timing = df.sweep.timing
			}
		}
		n, created, err := o.writeProposals(cmd, df, inv, rep.Proposals, so)
		if err != nil {
			return err
		}
		rep.Written, rep.Created = n, created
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
		entries := map[string]inventory.Target{}
		used := map[string]inventory.Target{}
		for _, n := range left {
			if li >= len(n.Logins) {
				bad = append(bad, discovery.Proposal{Target: n.Target, Candidate: *n.Candidate,
					Reason: "no discovery credential worked: " + lastErr[n.Target.Name]})
				continue
			}
			rest = append(rest, n)
			entry, use, err := withLogin(inv, n.Target, n.Logins[li])
			if err != nil {
				lastErr[n.Target.Name] = err.Error()
				continue
			}
			if use.Transport == "" {
				use.Transport = "ssh"
			}
			entries[n.Target.Name], used[n.Target.Name] = entry, use
			batch = append(batch, use)
		}
		left = rest
		if len(batch) == 0 {
			if len(left) == 0 {
				break
			}
			continue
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
		for _, n := range left {
			if got := done[n.Target.Name]; got != nil {
				obs = append(obs, got)
				t, entry := used[n.Target.Name], entries[n.Target.Name]
				t.Labels, entry.Labels = n.Target.Labels, n.Target.Labels
				ok = append(ok, discovery.Proposal{Target: t, Candidate: *n.Candidate, Mapped: true, Login: n.Logins[li].String(), Entry: &entry})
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

// withLogin returns a proposed target with a discovery login: the
// target as written (only what profiles and defaults do not supply), and
// as nav uses it.
func withLogin(inv *inventory.Inventory, t inventory.Target, l inventory.Login) (entry, use inventory.Target, err error) {
	if l.Access != "" {
		t.Access = []string{l.Access}
	} else {
		t.Credentials, t.User = l.Credentials, l.User
		t.Transport = l.Transport
	}
	if l.Transport == "snmp" || t.Platform == "snmp" {
		// The sweep's SSH port is not the SNMP port.
		t.Transport, t.Port = "snmp", 0
	}
	use, err = inv.Resolve(t)
	if err != nil {
		return t, t, err
	}
	return inv.Minimize(t), use, nil
}

// union joins two scopes, keeping order and dropping repeats.
func union(a, b discovery.Scope) discovery.Scope {
	out := slices.Clone(a)
	for _, p := range b {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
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
	from := strings.Join(names, ", ")
	if sw := rep.Sweep; sw != nil {
		if from != "" {
			from += " and "
		}
		from += fmt.Sprintf("a sweep (%d of %d addresses up, %d probes, %s)", sw.Hosts, sw.Addresses, sw.Probes, sw.Timing)
	}
	_, _ = fmt.Fprintf(w, "%s: %d devices, %d links from %s\n", rep.Network, rep.Devices, rep.Links, from)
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
		for i, c := range rep.Unsupported {
			if i == 8 {
				us = append(us, fmt.Sprintf("and %d more", len(rep.Unsupported)-8))
				break
			}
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
		if rep.Created != "" {
			_, _ = fmt.Fprintf(w, "created %s\n", rep.Created)
		}
		return nil
	}
	_, _ = fmt.Fprintln(w)
	rows := make([][]string, 0, len(rep.Proposals))
	for _, p := range rep.Proposals {
		status := "mapped with " + p.Login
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
	case rep.Created != "":
		_, _ = fmt.Fprintf(w, "\ncreated %s with %d target(s); set their credentials, then run nav check\n", rep.Created, rep.Written)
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
// file, after showing them and asking unless --yes. With starter set there
// is no inventory file yet: a new one is written from inventory.Starter.
// It returns how many targets it added and the file it created, if any.
func (o *options) writeProposals(cmd *cobra.Command, df *discoverFlags, inv *inventory.Inventory, props []discovery.Proposal, starter *inventory.StarterOptions) (int, string, error) {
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
		cs := []string{c}
		if p.Candidate.Guess != "" {
			cs = append(cs, "Sweep: "+p.Candidate.Guess)
		}
		e := p.Target
		if p.Entry != nil {
			e = *p.Entry
		}
		// The written entry says which profile supplies its login.
		if r, err := inv.Resolve(e); err == nil {
			e.Origins = r.Origins
		}
		add = append(add, e)
		comments = append(comments, cs)
	}
	if len(add) == 0 && starter == nil {
		return 0, "", nil
	}
	path := o.inventoryFile()
	if path == "" {
		path = DefaultInventory
	}
	var src []byte
	if starter != nil {
		src = inventory.Starter(*starter)
	} else {
		var err error
		if src, err = os.ReadFile(path); err != nil {
			return 0, "", err
		}
	}
	out, err := inventory.AppendTargets(src, add, comments)
	if err != nil {
		return 0, "", fmt.Errorf("--write: %w", err)
	}
	errw := cmd.ErrOrStderr()
	if starter != nil {
		_, _ = fmt.Fprintf(errw, "creating %s (every option listed, unused ones commented out) with %d target(s):\n", path, len(add))
	} else {
		_, _ = fmt.Fprintf(errw, "adding to %s:\n", path)
	}
	pre := commonPrefix(src, out)
	suf := min(commonSuffix(src, out), len(out)-pre)
	if diff := strings.TrimRight(string(out[pre:len(out)-suf]), "\n"); diff != "" {
		for _, l := range strings.Split(diff, "\n") {
			_, _ = fmt.Fprintf(errw, "+ %s\n", l)
		}
	}
	if !df.yes {
		q := fmt.Sprintf("add %d target(s) to %s?", len(add), path)
		if starter != nil {
			q = fmt.Sprintf("write %s?", path)
		}
		_, _ = fmt.Fprintf(errw, "%s [y/N] ", q)
		ans, err := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, "", err
		}
		if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
			_, _ = fmt.Fprintln(errw, "not written")
			return 0, "", nil
		}
	}
	mode := os.FileMode(0o600)
	if st, err := os.Stat(path); err == nil {
		if starter != nil {
			return 0, "", fmt.Errorf("--write: %s appeared while nav discover ran; not overwritten", path)
		}
		mode = st.Mode().Perm()
	}
	tmp := path + ".nav-tmp"
	if err := os.WriteFile(tmp, out, mode); err != nil {
		return 0, "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return 0, "", err
	}
	created := ""
	if starter != nil {
		created = path
	}
	return len(add), created, nil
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

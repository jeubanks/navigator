package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jeubanks/navigator/pkg/discovery"
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/output"
	"github.com/jeubanks/navigator/pkg/transport"
)

// sweepFlags are the flags of nav scan and of nav discover's sweep.
type sweepFlags struct {
	ports      string
	timing     string
	icmp       bool
	snmp       []string
	noMNDP     bool
	noIdentify bool
	yes        bool
}

func (sf *sweepFlags) register(cmd *cobra.Command, withYes bool) {
	f := cmd.Flags()
	f.StringVar(&sf.ports, "ports", "", "TCP ports to probe, comma separated (default "+joinPorts(discovery.DefaultPorts)+"; the first three decide whether a host is up)")
	f.StringVar(&sf.timing, "timing", "", "sweep speed: cautious, balanced (default) or aggressive")
	f.BoolVar(&sf.icmp, "icmp", false, "also send one unprivileged ICMP echo to each address (macOS; Linux with ping_group_range)")
	f.StringSliceVar(&sf.snmp, "snmp", nil, "SNMP v2c community reference to try for sysDescr on live hosts (repeatable; adds to discovery.credentials.snmp)")
	f.BoolVar(&sf.noMNDP, "no-mndp", false, "do not listen for (or ask for) MikroTik MNDP announcements on UDP 5678")
	f.BoolVar(&sf.noIdentify, "no-identify", false, "do not read HTTP, TLS or reverse DNS on live hosts (the SSH greeting is still read)")
	if withYes {
		f.BoolVarP(&sf.yes, "yes", "y", false, "do not ask before sweeping more than 4096 addresses")
	}
}

func joinPorts(ps []int) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ",")
}

func parsePorts(s string) ([]int, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var out []int
	for _, f := range strings.Split(s, ",") {
		p, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("--ports: %q is not a TCP port", f)
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out, nil
}

// Sweep hooks, as variables so tests run without the real network, ARP
// table or UDP 5678.
var (
	sweepLocalNets = discovery.LocalNetworks
	sweepGateway   = discovery.DefaultGateway
	sweepLocalAddr = discovery.LocalAddrs
	sweepHooks     = func(o *discovery.Options) {}
)

// sweepPlan is a sweep ready to run.
type sweepPlan struct {
	ranges  []discovery.Range
	opt     discovery.Options
	gateway netip.Addr
	nets    []discovery.LocalNet
	skipped int // addresses outside the scope or ignored
}

// planSweep expands ranges and builds the sweep options. Only addresses
// inside scope (when set) and outside ignore are probed. SNMP
// communities are resolved now, so prompts come before the sweep.
func (o *options) planSweep(ctx context.Context, sf *sweepFlags, specs []string, timing string, scope, ignore discovery.Scope, snmpRefs []string, secrets *transport.Secrets) (*sweepPlan, error) {
	nets, _ := sweepLocalNets()
	ranges, err := discovery.ParseRanges(specs, func() ([]discovery.LocalNet, error) { return nets, nil })
	if err != nil {
		return nil, err
	}
	ports, err := parsePorts(sf.ports)
	if err != nil {
		return nil, err
	}
	if sf.timing != "" {
		timing = sf.timing
	}
	tm, err := discovery.ParseTiming(timing)
	if err != nil {
		return nil, err
	}
	all := discovery.Addrs(ranges, ignore)
	var addrs []netip.Addr
	for _, a := range all {
		if len(scope) == 0 || scope.Contains(a.String()) {
			addrs = append(addrs, a)
		}
	}
	p := &sweepPlan{ranges: ranges, nets: nets, skipped: len(discovery.Addrs(ranges, nil)) - len(addrs)}
	p.gateway = sweepGateway(ctx)
	for _, r := range snmpRefs {
		if _, err := secrets.Resolve(r, "SNMP community for the sweep ("+r+")"); err != nil {
			return nil, err
		}
	}
	p.opt = discovery.Options{
		Addrs: addrs, Ports: ports, Timing: tm, ICMP: sf.icmp, Identify: !sf.noIdentify,
		SNMP: snmpRefs, SNMPProbe: discovery.SNMPGet(func(ref string) (string, error) {
			return secrets.Resolve(ref, "SNMP community for the sweep ("+ref+")")
		}),
		MNDP: !sf.noMNDP, MNDPRefresh: discovery.BroadcastAddrs(nets),
		Gateway: p.gateway, Local: sweepLocalAddr(),
	}
	sweepHooks(&p.opt)
	return p, nil
}

// confirm asks before a large sweep unless yes.
func (p *sweepPlan) confirm(cmd *cobra.Command, yes bool) error {
	n := len(p.opt.Addrs)
	if n <= discovery.MaxSweep || yes {
		return nil
	}
	w := cmd.ErrOrStderr()
	_, _ = fmt.Fprintf(w, "sweep %d addresses in %s with about %d TCP connects? [y/N] ", n, p.rangesText(), n*min(3, max(len(p.opt.Ports), 3)))
	ans, err := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
		return errors.New("sweep not started")
	}
	return nil
}

func (p *sweepPlan) rangesText() string {
	var s []string
	for _, r := range p.ranges {
		t := r.Spec
		if r.From != "" {
			t = fmt.Sprintf("%s (%s, %s)", prefixesText(r.Prefixes), r.Spec, r.From)
		}
		s = append(s, t)
	}
	return strings.Join(s, ", ")
}

func prefixesText(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, ",")
}

// run sweeps, telling stderr what it is doing when verbose.
func (o *options) runSweep(cmd *cobra.Command, p *sweepPlan) (*discovery.Result, error) {
	errw := cmd.ErrOrStderr()
	_, _ = fmt.Fprintf(errw, "sweeping %d addresses in %s (%s timing", len(p.opt.Addrs), p.rangesText(), p.opt.Timing.Name)
	if p.skipped > 0 {
		_, _ = fmt.Fprintf(errw, "; %d outside the scope or ignored", p.skipped)
	}
	_, _ = fmt.Fprintln(errw, ")")
	if o.verbose {
		p.opt.Progress = func(msg string) { _, _ = fmt.Fprintf(errw, "  %s\n", msg) }
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	res, err := discovery.Sweep(ctx, p.opt)
	if err != nil {
		return nil, err
	}
	return res, nil
}

// localVia returns the local subnets that hold the gateway: swept hosts
// there hang off it on the map.
func (p *sweepPlan) localVia() discovery.Scope {
	var out discovery.Scope
	for _, n := range p.nets {
		if p.gateway.IsValid() && n.Prefix.Contains(p.gateway) {
			out = append(out, n.Prefix)
		}
	}
	return out
}

func (p *sweepPlan) gatewayText() string {
	if p.gateway.IsValid() {
		return p.gateway.String()
	}
	return ""
}

// snmpRefs are the communities the sweep may try: --snmp, the v1/v2c
// access profiles for snmp with discover: true, then
// discovery.credentials.snmp.
func snmpRefs(flag []string, inv *inventory.Inventory) []string {
	out := slices.Clone(flag)
	refs, _ := inv.SNMPDiscoverRefs()
	for _, r := range refs {
		if !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	for _, l := range inv.Discovery.Credentials["snmp"] {
		if l.Credentials != "" && !slices.Contains(out, l.Credentials) {
			out = append(out, l.Credentials)
		}
	}
	return out
}

// scanTable lists swept hosts.
func scanTable(res *discovery.Result) output.TableData {
	rows := make([][]string, 0, len(res.Hosts))
	for _, h := range res.Hosts {
		ports := make([]string, len(h.OpenPorts))
		for i, p := range h.OpenPorts {
			ports[i] = strconv.Itoa(p)
		}
		name := h.Name
		switch {
		case h.Self:
			name += " (this machine)"
		case h.Gateway:
			name += " (gateway)"
		}
		rows = append(rows, []string{h.Address, dash(h.MAC), dash(strings.TrimSpace(name)), dash(h.Platform), dash(strings.Join(ports, ",")), strings.Join(h.Methods, ","), dash(h.Guess)})
	}
	return output.TableData{Head: []string{"address", "mac", "name", "platform", "open", "seen by", "guess"}, Body: rows, Data: res}
}

func newScanCmd(o *options) *cobra.Command {
	sf := &sweepFlags{}
	cmd := &cobra.Command{
		Use:   "scan <range|auto>...",
		Short: "Sweep address ranges for hosts, without credentials, and guess what each one is",
		Long: `Scan finds the hosts in the ranges given (a CIDR such as 10.0.10.0/24, a
dash range such as 10.0.10.1-50, an address, auto for this machine's
own subnets, or auto:<interface> for one interface's) and prints what each one answered. It needs no inventory and
no privileges, and logs in to nothing:

  - TCP connects to a short list of ports (a refused connection counts as
    an answer); the first three are tried on every address, the rest only
    on hosts that are up;
  - this machine's ARP table, which holds every host on a local subnet
    that answered anything;
  - the SSH greeting, and unless --no-identify an HTTP GET /, the TLS
    certificate name and reverse DNS;
  - MikroTik MNDP announcements on UDP 5678 (unless --no-mndp);
  - with --icmp, one unprivileged ICMP echo per address;
  - with --snmp or discovery.credentials.snmp, one SNMP v2c GET of the
    system group with each community in turn.

Probes are paced by --timing (cautious 50, balanced 200, aggressive 1000
per second) and every reply is size-capped. More than 4096 addresses
need --yes. discovery.ignore is never probed. nav discover --range runs
the same sweep and then maps and proposes what it finds.`,
		Example: `  nav scan auto
  nav scan 10.0.10.0/24 --timing cautious
  nav scan 10.0.10.1-50 --snmp keyring:snmp-ro -o json`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			inv, _, err := o.loadInventoryOrEmpty()
			if err != nil {
				return err
			}
			ignore, err := discovery.ParseScope(inv.Discovery.Ignore)
			if err != nil {
				return err
			}
			p, err := o.planSweep(cmd.Context(), sf, args, "", nil, ignore, snmpRefs(sf.snmp, inv), o.secrets())
			if err != nil {
				return err
			}
			if err := p.confirm(cmd, sf.yes); err != nil {
				return err
			}
			start := time.Now()
			res, err := o.runSweep(cmd, p)
			if err != nil {
				return err
			}
			if o.format != output.Table {
				return o.render(cmd.OutOrStdout(), res)
			}
			if err := o.render(cmd.OutOrStdout(), scanTable(res)); err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(w, "\n%d hosts up of %d addresses, %d probes in %s\n", len(res.Hosts), res.Addresses, res.Probes, time.Since(start).Round(100*time.Millisecond))
			for _, warn := range res.Warnings {
				_, _ = fmt.Fprintf(w, "warning: %s\n", warn)
			}
			return nil
		},
	}
	sf.register(cmd, true)
	return cmd
}

// loadInventoryOrEmpty loads the inventory file, or an empty inventory
// (no built-in localhost) when there is none. exists says which.
func (o *options) loadInventoryOrEmpty() (inv *inventory.Inventory, exists bool, err error) {
	path := o.inventoryFile()
	if path == "" {
		return &inventory.Inventory{}, false, nil
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return &inventory.Inventory{}, false, nil
	}
	inv, err = inventory.Load(path)
	return inv, err == nil, err
}

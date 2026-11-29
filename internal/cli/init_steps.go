package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/jeubanks/navigator/pkg/discovery"
	"github.com/jeubanks/navigator/pkg/drift"
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/output"
	"github.com/jeubanks/navigator/pkg/setup"
	"github.com/jeubanks/navigator/pkg/transport"
	"github.com/jeubanks/navigator/pkg/workspace"
)

// wizard is one nav init run. ask is nil when an answers file is
// replayed: then every step takes its answer from a and asks nothing.
type wizard struct {
	o     *options
	cmd   *cobra.Command
	ask   asker
	a     *setup.Answers
	specs []module.SetupSpec
	ws    *workspace.Workspace
	errw  io.Writer
	date  string
	// keys are host keys chosen for trust, written once the site exists.
	keys []hostKey
	// outside are devices the sweep heard (MikroTik MNDP announces itself
	// across the segment) whose addresses are outside the ranges asked
	// for. They are shown but never become targets.
	outside []discovery.Candidate
}

type hostKey struct {
	target, addr string
	key          ssh.PublicKey
}

func (z *wizard) ctx() context.Context {
	if c := z.cmd.Context(); c != nil {
		return c
	}
	return context.Background()
}

func (z *wizard) say(format string, args ...any) {
	_, _ = fmt.Fprintf(z.errw, format+"\n", args...)
}

// interactive reports whether the wizard asks (no answers file).
func (z *wizard) interactive() bool { return z.ask != nil }

// keyringService is the keyring service of project p.
func keyringService(name string, shared bool) string {
	if shared {
		return workspace.KeyringBase
	}
	return workspace.KeyringBase + "/" + name
}

// stepNetworks picks the ranges to sweep: this machine's subnets to tick
// and ranges to type. With one subnet it is ticked already; on several
// networks none is, so the choice is the user's.
func (z *wizard) stepNetworks(cur []string, curTiming string) error {
	if !z.interactive() {
		if len(z.a.Ranges) > 0 {
			if _, err := discovery.ParseRanges(z.a.Ranges, sweepLocalNets); err != nil {
				return fmt.Errorf("answers: ranges: %w", err)
			}
		}
		return nil
	}
	nets, _ := sweepLocalNets()
	nets = discovery.UniqueNets(nets)
	var opts []module.Choice
	var defs []string
	for _, n := range nets {
		v := n.Prefix.String()
		opts = append(opts, module.Choice{Value: v, Label: fmt.Sprintf("%-18s on %s (this machine is %s)", v, n.Interface, n.Addr)})
		if slices.Contains(cur, v) || cur == nil && len(nets) == 1 {
			defs = append(defs, v)
		}
	}
	var picked []string
	if len(opts) > 0 {
		help := "Space ticks, enter accepts. Tick none to type ranges, or to add devices by hand."
		if len(nets) > 1 {
			help = "This machine is on several networks: tick the ones to sweep (none is ticked for you). " + help
		}
		var err error
		if picked, err = z.ask.askMulti(prompt{id: "ranges.local", title: "Which of this machine's networks should nav sweep for devices?", help: help, options: opts, values: defs}); err != nil {
			return err
		}
	}
	var extra []string
	for _, r := range cur {
		if !slices.ContainsFunc(opts, func(c module.Choice) bool { return c.Value == r }) {
			extra = append(extra, r)
		}
	}
	more, err := z.ask.ask(prompt{
		id: "ranges.extra", kind: pInput, title: "Other ranges to sweep (optional)",
		help:  "Comma separated: CIDRs (10.0.20.0/24), dash ranges (10.0.20.1-50) or addresses. Leave empty for none.",
		value: strings.Join(extra, ", "),
		validate: func(s string) error {
			if strings.TrimSpace(s) == "" {
				return nil
			}
			_, err := discovery.ParseRanges([]string{s}, nil)
			return err
		},
	})
	if err != nil {
		return err
	}
	ranges := picked
	for _, r := range strings.Split(more, ",") {
		if r = strings.TrimSpace(r); r != "" && !slices.Contains(ranges, r) {
			ranges = append(ranges, r)
		}
	}
	z.a.Ranges = ranges
	if len(ranges) == 0 {
		return nil
	}
	def := curTiming
	if def == "" {
		def = "cautious"
	}
	t, err := z.ask.ask(prompt{id: "timing", kind: pSelect, title: "How fast may nav sweep?", value: def, options: []module.Choice{
		{Value: "cautious", Label: "cautious: 50 probes a second, gentle on firewalls and IDS (recommended)"},
		{Value: "balanced", Label: "balanced: 200 a second"},
		{Value: "aggressive", Label: "aggressive: 1000 a second, for lab networks"},
	}})
	z.a.Timing = t
	return err
}

// stepDevices picks the device types and asks each one's access
// questions. cur holds the answers already in the file (update mode).
func (z *wizard) stepDevices(only []string, cur map[string]map[string]string) error {
	if !z.interactive() {
		for typ, d := range z.a.Devices {
			spec, ok := setup.Spec(z.specs, typ)
			if !ok {
				return fmt.Errorf("answers: devices: unknown device type %q (nav modules lists them; want %s)", typ, strings.Join(specTypes(z.specs), ", "))
			}
			if _, err := setup.BuildProfile(spec, d.Values); err != nil {
				return fmt.Errorf("answers: %w", err)
			}
		}
		return nil
	}
	types := only
	if types == nil {
		var opts []module.Choice
		var defs []string
		for _, s := range z.specs {
			opts = append(opts, module.Choice{Value: s.Type, Label: s.Title + ": " + s.Description})
			if _, ok := z.a.Devices[s.Type]; ok {
				defs = append(defs, s.Type)
			}
		}
		var err error
		types, err = z.ask.askMulti(prompt{id: "devices", title: "What kinds of devices are at this site?", help: "Each one you tick asks once how nav logs in to all devices of that kind (an access profile).", options: opts, values: defs, min: 1})
		if err != nil {
			return err
		}
	}
	if z.a.Devices == nil {
		z.a.Devices = map[string]setup.Device{}
	}
	for _, typ := range types {
		spec, _ := setup.Spec(z.specs, typ)
		d := z.a.Devices[typ]
		vals, err := z.askProfile(spec, cur[typ])
		if err != nil {
			return err
		}
		d.Values = vals
		z.a.Devices[typ] = d
	}
	return nil
}

func specTypes(specs []module.SetupSpec) []string {
	out := make([]string, len(specs))
	for i, s := range specs {
		out[i] = s.Type
	}
	return out
}

// askProfile asks one device type's questions, defaults from cur.
func (z *wizard) askProfile(spec module.SetupSpec, cur map[string]string) (map[string]string, error) {
	z.say("\n%s", spec.Title)
	vals := map[string]string{}
	was := withDefaults(spec, cur)
	for _, q := range spec.Questions {
		if !q.Applies(vals) {
			continue
		}
		// Two questions can fill one field (SNMP's v2c community and v3
		// auth password are both credentials): a saved value is only this
		// question's answer if the question applied when it was saved.
		def, ok := cur[q.Field]
		if !ok || !q.Applies(was) {
			def = setup.Value(q)
		}
		id := spec.Type + "." + q.Field
		var v string
		var err error
		switch q.Kind {
		case module.AskCredential:
			v, err = z.askCredential(id, q, def)
		case module.AskConfirm:
			var b bool
			b, err = askConfirm(z.ask, id, q.Title, q.Help, def == "true")
			v = fmt.Sprint(b)
		case module.AskSelect:
			v, err = z.ask.ask(prompt{id: id, kind: pSelect, title: q.Title, help: q.Help, value: def, options: q.Options})
		default:
			v, err = z.ask.ask(prompt{id: id, kind: pInput, title: q.Title, help: q.Help, value: def, validate: func(s string) error {
				if strings.TrimSpace(s) == "" && !q.Optional {
					return errors.New("needs an answer")
				}
				return nil
			}})
		}
		if err != nil {
			return nil, err
		}
		vals[q.Field] = v
	}
	def := cur[setup.DiscoverField] == "true"
	b, err := askConfirm(z.ask, spec.Type+"."+setup.DiscoverField,
		"Let nav discover log in to NEW "+spec.Title+" it finds with this login?",
		"Off: nav discover only proposes devices that are not in the inventory, and never logs in to them.", def)
	if err != nil {
		return nil, err
	}
	vals[setup.DiscoverField] = fmt.Sprint(b)
	return vals, nil
}

// withDefaults is cur with every field it lacks set to its question's
// default: the answers a saved profile was written with, for telling
// which questions applied to it.
func withDefaults(spec module.SetupSpec, cur map[string]string) map[string]string {
	out := maps.Clone(cur)
	if out == nil {
		out = map[string]string{}
	}
	for _, q := range spec.Questions {
		if _, ok := out[q.Field]; !ok {
			out[q.Field] = setup.Value(q)
		}
	}
	return out
}

var credLabels = map[string]string{
	module.CredNone:     "none",
	module.CredAgent:    "SSH agent only",
	module.CredFile:     "SSH key file",
	module.CredKeyring:  "password in the OS keyring (stored now or with nav keyring set)",
	module.CredPassword: "ask for it on every run",
	module.CredEnv:      "environment variable",
	module.CredSSH:      "the same password as the SSH login",
}

// askCredential asks how a secret is supplied and returns its reference.
// For the keyring it offers to store the secret now, in the project's
// own keyring service; the secret itself goes nowhere else.
func (z *wizard) askCredential(id string, q module.Question, def string) (string, error) {
	method, arg := module.CredNone, ""
	switch scheme, rest, ok := strings.Cut(def, ":"); {
	case def == "":
	case ok:
		method, arg = scheme, rest
	default:
		method = def
	}
	if !slices.Contains(q.Methods, method) && len(q.Methods) > 0 {
		method = q.Methods[0]
	}
	opts := make([]module.Choice, len(q.Methods))
	for i, m := range q.Methods {
		opts[i] = module.Choice{Value: m, Label: credLabels[m]}
	}
	m, err := z.ask.ask(prompt{id: id, kind: pSelect, title: q.Title, help: q.Help, value: method, options: opts})
	if err != nil {
		return "", err
	}
	if m != method {
		arg = ""
	}
	switch m {
	case module.CredNone:
		return "", nil
	case module.CredFile:
		if arg == "" {
			arg = "~/.ssh/id_ed25519"
		}
		p, err := z.ask.ask(prompt{id: id + ".file", kind: pInput, title: "Private key file", value: arg, validate: nonEmpty})
		if err != nil {
			return "", err
		}
		if _, err := os.Stat(expandTilde(p)); err != nil {
			z.say("note: %s is not on this machine; nav reads it when it logs in", p)
		}
		return "file:" + p, nil
	case module.CredEnv:
		v, err := z.ask.ask(prompt{id: id + ".env", kind: pInput, title: "Environment variable", value: arg, validate: nonEmpty})
		return "env:" + v, err
	case module.CredKeyring:
		if arg == "" {
			arg = q.Keyring
		}
		name, err := z.ask.ask(prompt{id: id + ".keyring", kind: pInput, title: "Keyring entry name", help: "Stored under the service " + transport.CurrentKeyringService() + ", so other projects never read it.", value: arg, validate: nonEmpty})
		if err != nil {
			return "", err
		}
		_, have := keyringGet(name)
		store, err := askConfirm(z.ask, id+".store", "Store the secret for keyring:"+name+" now?", keyringHaveNote(have == nil), have != nil)
		if err != nil {
			return "", err
		}
		if store {
			if err := z.storeSecret(id, name); err != nil {
				return "", err
			}
		}
		return "keyring:" + name, nil
	}
	return m, nil
}

func keyringHaveNote(have bool) string {
	if have {
		return "The keyring already holds one; yes replaces it."
	}
	return "No: store it later with nav keyring set <name>."
}

// storeSecret asks for a secret twice, hidden, and stores it.
func (z *wizard) storeSecret(id, name string) error {
	for {
		p1, err := z.ask.ask(prompt{id: id + ".secret", kind: pPassword, title: "Secret for keyring:" + name, validate: nonEmpty})
		if err != nil {
			return err
		}
		p2, err := z.ask.ask(prompt{id: id + ".again", kind: pPassword, title: "Again"})
		if err != nil {
			return err
		}
		if p1 != p2 {
			z.say("they do not match; once more")
			continue
		}
		if err := keyringSet(name, p1); err != nil {
			return err
		}
		z.say("stored keyring:%s (service %s)", name, transport.CurrentKeyringService())
		return nil
	}
}

func nonEmpty(s string) error {
	if strings.TrimSpace(s) == "" {
		return errors.New("needs an answer")
	}
	return nil
}

func expandTilde(p string) string {
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, rest)
		}
	}
	return p
}

// ticked returns the specs of the device types in the answers, in order.
func (z *wizard) ticked() []module.SetupSpec {
	var out []module.SetupSpec
	for _, s := range z.specs {
		if _, ok := z.a.Devices[s.Type]; ok {
			out = append(out, s)
		}
	}
	return out
}

// found is a swept device that a device type can read.
type found struct {
	p    discovery.Proposal
	spec module.SetupSpec
}

// sweep sweeps the answers' ranges and returns what nav found that is
// not in inv: devices a ticked type claims, and the rest by platform.
// seen holds every address that answered.
func (z *wizard) sweep(inv *inventory.Inventory, types []module.SetupSpec) (claim []found, other []discovery.Candidate, seen map[string]bool, prefixes discovery.Scope, err error) {
	ignore, err := discovery.ParseScope(inv.Discovery.Ignore)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	sf := &sweepFlags{}
	plan, err := z.o.planSweep(z.ctx(), sf, z.a.Ranges, z.a.Timing, nil, ignore, snmpRefs(nil, inv), z.o.secrets())
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if n := len(plan.opt.Addrs); n > discovery.MaxSweep {
		ok := false
		if z.interactive() {
			ok, err = askConfirm(z.ask, "sweep.large", fmt.Sprintf("Sweep %d addresses? That is a lot of probes.", n), "", false)
			if err != nil {
				return nil, nil, nil, nil, err
			}
		}
		if !ok {
			return nil, nil, nil, nil, fmt.Errorf("%d addresses is more than %d; sweep smaller ranges", n, discovery.MaxSweep)
		}
	}
	res, err := z.o.runSweep(z.cmd, plan)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	for _, w := range res.Warnings {
		z.say("warning: %s", w)
	}
	seen = map[string]bool{}
	for _, h := range res.Hosts {
		seen[h.Address] = true
	}
	// Every candidate becomes a proposal: nav logs in to nothing here.
	quiet := *inv
	quiet.Access = map[string]inventory.Profile{}
	for n, p := range inv.Access {
		p.Discover = false
		quiet.Access[n] = p
	}
	quiet.Discovery.Credentials = nil
	prefixes = discovery.Prefixes(plan.ranges)
	pl := &discovery.Planner{Inventory: &quiet, Scope: prefixes, Ignore: ignore, Mapped: map[string]bool{}, Network: z.a.Network, Date: z.date}
	out := pl.Plan(discovery.Candidates(res.Hosts, nil))
	z.outside = nil
	for _, p := range out.Proposals {
		if !inRanges(prefixes, p.Candidate) {
			z.outside = append(z.outside, p.Candidate)
			continue
		}
		if s, ok := setup.TypeFor(types, p.Candidate.Platform); ok {
			claim = append(claim, found{p: p, spec: s})
		} else {
			other = append(other, p.Candidate)
		}
	}
	for _, c := range out.Unsupported {
		if inRanges(prefixes, c) {
			other = append(other, c)
		}
	}
	answered := 0
	for _, h := range res.Hosts {
		if prefixes.Contains(h.Address) {
			answered++
		}
	}
	z.say("%d of %d addresses answered", answered, res.Addresses)
	return claim, other, seen, prefixes, nil
}

// inRanges reports whether one of c's addresses is inside the swept
// ranges. A candidate with no address at all (heard by MAC only) is
// outside: nav cannot say it belongs to them.
func inRanges(ranges discovery.Scope, c discovery.Candidate) bool {
	return slices.ContainsFunc(c.Addresses, ranges.Contains)
}

// review shows what the sweep found and returns the devices to keep.
func (z *wizard) review(claim []found, other []discovery.Candidate) ([]found, error) {
	if n := len(z.outside); n > 0 {
		var names []string
		for _, c := range z.outside {
			names = append(names, dash(firstAddr(c))+" "+c.Name)
		}
		z.say("%d device(s) outside the sweep ranges announced themselves (MikroTik MNDP) and are not added: %s", n, strings.Join(names, ", "))
	}
	if len(claim)+len(other) == 0 {
		z.say("the sweep found no new devices")
		return nil, nil
	}
	rows := make([][]string, 0, len(claim)+len(other))
	for _, f := range claim {
		rows = append(rows, []string{f.p.Target.Address, f.p.Target.Name, dash(deviceText(f.p.Candidate)), f.spec.Title})
	}
	unread := 0
	for _, c := range other {
		if c.Platform == "" {
			unread++ // no module reads it: on the map only
			continue
		}
		addr := ""
		if len(c.Addresses) > 0 {
			addr = c.Addresses[0]
		}
		rows = append(rows, []string{dash(addr), c.Name, dash(deviceText(c)), "not added: tick a device type for " + c.Platform})
	}
	if len(rows) > 0 {
		_, _ = fmt.Fprintln(z.errw)
		_ = output.Render(z.errw, output.Table, output.TableData{Head: []string{"address", "name", "device", "becomes"}, Body: rows})
	}
	if unread > 0 {
		z.say("%d more device(s) answered that no module reads (cameras, APs, printers...): nav scan %s lists them", unread, strings.Join(z.a.Ranges, " "))
	}
	_, _ = fmt.Fprintln(z.errw)
	if len(claim) == 0 {
		return nil, nil
	}
	if !z.interactive() {
		var keep []found
		for _, f := range claim {
			if z.a.Keep.Wants(f.p.Target.Address, f.p.Target.Name) {
				keep = append(keep, f)
			}
		}
		return keep, nil
	}
	opts := make([]module.Choice, len(claim))
	defs := make([]string, len(claim))
	for i, f := range claim {
		opts[i] = module.Choice{Value: f.p.Target.Address, Label: fmt.Sprintf("%-15s %-20s %s", f.p.Target.Address, f.p.Target.Name, f.spec.Title)}
		defs[i] = f.p.Target.Address
	}
	picked, err := z.ask.askMulti(prompt{id: "keep", title: "Which devices should nav add as targets?", help: "Untick devices nav must not log in to. Space toggles, enter accepts.", options: opts, values: defs})
	if err != nil {
		return nil, err
	}
	z.a.Keep = setup.Keep{Hosts: picked}
	if len(picked) == 0 {
		z.a.Keep = setup.Keep{Mode: setup.KeepNone}
	}
	var keep []found
	for _, f := range claim {
		if slices.Contains(picked, f.p.Target.Address) {
			keep = append(keep, f)
		}
	}
	return keep, nil
}

func firstAddr(c discovery.Candidate) string {
	if len(c.Addresses) > 0 {
		return c.Addresses[0]
	}
	return ""
}

func deviceText(c discovery.Candidate) string {
	s := strings.TrimSpace(c.Vendor + " " + c.Model)
	if s == "" {
		s = c.Guess
	}
	return s
}

// targetsFrom turns kept devices and hand-added targets into inventory
// targets, with the comment written above each.
func (z *wizard) targetsFrom(keep []found, inv *inventory.Inventory) ([]inventory.Target, [][]string, error) {
	var ts []inventory.Target
	var cs [][]string
	taken := func(n string) bool {
		return slices.ContainsFunc(inv.Targets, func(t inventory.Target) bool { return strings.EqualFold(t.Name, n) }) ||
			slices.ContainsFunc(ts, func(t inventory.Target) bool { return strings.EqualFold(t.Name, n) })
	}
	for _, f := range keep {
		t := setup.NewTarget(f.spec, f.p.Target.Name, f.p.Target.Address, f.p.Candidate.Platform, f.p.Target.Port)
		t.Labels = f.p.Target.Labels
		c := "Added by nav init on " + z.date
		if what := deviceText(f.p.Candidate); what != "" {
			c += ": " + what
		}
		ts, cs = append(ts, t), append(cs, []string{c})
	}
	for _, h := range z.a.Targets {
		spec, ok := setup.Spec(z.specs, h.Type)
		if !ok {
			return nil, nil, fmt.Errorf("target %s: unknown device type %q", h.Name, h.Type)
		}
		if _, ok := z.a.Devices[h.Type]; !ok && !inventoryHasType(inv, spec) {
			return nil, nil, fmt.Errorf("target %s: device type %s is not set up (add it under devices)", h.Name, h.Type)
		}
		if taken(h.Name) {
			continue // already there: a replay adds it once
		}
		t := setup.NewTarget(spec, h.Name, h.Address, "", h.Port)
		ts, cs = append(ts, t), append(cs, []string{"Added by nav init on " + z.date + " (by hand)"})
	}
	return ts, cs, nil
}

// inventoryHasType reports whether inv has a profile for spec already.
func inventoryHasType(inv *inventory.Inventory, spec module.SetupSpec) bool {
	return len(profilesFor(inv, spec)) > 0
}

// profilesFor names the access profiles of inv that serve device type
// spec: the one named after it, else those with its match, or with its
// transport and a platform it claims.
func profilesFor(inv *inventory.Inventory, spec module.SetupSpec) []string {
	if inv == nil {
		return nil
	}
	if _, ok := inv.Access[spec.Type]; ok {
		return []string{spec.Type}
	}
	var out []string
	for _, n := range slicesSorted(inv.Access) {
		p := inv.Access[n]
		if spec.Transport != "" && p.Transport != spec.Transport {
			continue
		}
		if spec.Transport == "" && p.Transport == "snmp" {
			continue
		}
		if p.Match.Equal(spec.Match) || spec.Transport != "" && p.Transport == spec.Transport ||
			slices.ContainsFunc(p.Match.Platform, func(pl string) bool { return slices.Contains(spec.Platforms, pl) }) {
			out = append(out, n)
		}
	}
	return out
}

func slicesSorted[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// stepHandTargets asks for devices the sweep did not find.
func (z *wizard) stepHandTargets(def bool) error {
	if !z.interactive() {
		return nil
	}
	types := z.ticked()
	if len(types) == 0 {
		return nil
	}
	opts := make([]module.Choice, len(types))
	for i, s := range types {
		opts[i] = module.Choice{Value: s.Type, Label: s.Title}
	}
	more, err := askConfirm(z.ask, "hand", "Add a device by its address?", "For devices the sweep did not find, or when you swept nothing.", def)
	for ; err == nil && more; more, err = askConfirm(z.ask, "hand.more", "Add another device by address?", "", false) {
		addr, err := z.ask.ask(prompt{id: "hand.address", kind: pInput, title: "Address (IP or DNS name)", validate: nonEmpty})
		if err != nil {
			return err
		}
		typ := types[0].Type
		if len(types) > 1 {
			if typ, err = z.ask.ask(prompt{id: "hand.type", kind: pSelect, title: "What is " + addr + "?", value: typ, options: opts}); err != nil {
				return err
			}
		}
		def := strings.NewReplacer(".", "-", ":", "-").Replace(addr)
		if _, err := netip.ParseAddr(addr); err != nil {
			def, _, _ = strings.Cut(addr, ".")
		}
		name, err := z.ask.ask(prompt{id: "hand.name", kind: pInput, title: "Name for it", value: def, validate: nonEmpty})
		if err != nil {
			return err
		}
		z.a.Targets = append(z.a.Targets, setup.TargetAnswer{Name: name, Address: addr, Type: typ})
	}
	return err
}

// stepHostKeys fetches the host keys of the SSH targets (no login),
// skipping ones files already trust, and picks the ones to trust.
func (z *wizard) stepHostKeys(inv *inventory.Inventory, targets []inventory.Target, files []string) error {
	var cands []hostKey
	for _, t := range targets {
		r, err := inv.Resolve(t)
		if err != nil || r.Transport != "ssh" || r.Address == "" {
			continue
		}
		addr := sshAddr(inv, r)
		if have, _ := transport.KnownHostsEntries(files, addr); len(have) > 0 {
			continue
		}
		if slices.ContainsFunc(z.keys, func(k hostKey) bool { return k.addr == addr }) {
			continue
		}
		key, err := transport.ScanHostKey(z.ctx(), addr, 5*time.Second)
		if err != nil {
			z.say("%s: no host key: %v", t.Name, err)
			continue
		}
		cands = append(cands, hostKey{target: t.Name, addr: addr, key: key})
	}
	if len(cands) == 0 {
		return nil
	}
	if !z.interactive() {
		if z.a.TrustHostKeys {
			z.keys = append(z.keys, cands...)
			return nil
		}
		for _, k := range cands {
			z.say("%s offers %s %s; not trusted (trust_host_keys: true, or nav known-hosts add %s)", k.addr, k.key.Type(), ssh.FingerprintSHA256(k.key), k.addr)
		}
		return nil
	}
	opts := make([]module.Choice, len(cands))
	defs := make([]string, len(cands))
	for i, k := range cands {
		opts[i] = module.Choice{Value: k.addr, Label: fmt.Sprintf("%-14s %-21s %s %s", k.target, k.addr, k.key.Type(), ssh.FingerprintSHA256(k.key))}
		defs[i] = k.addr
	}
	picked, err := z.ask.askMulti(prompt{id: "hostkeys", title: "Trust these SSH host keys for this site?",
		help: "nav fetched them without logging in. Check them against the devices if you can; unticked ones stay untrusted (nav known-hosts add later).", options: opts, values: defs})
	if err != nil {
		return err
	}
	for _, k := range cands {
		if slices.Contains(picked, k.addr) {
			z.keys = append(z.keys, k)
		}
	}
	z.a.TrustHostKeys = len(picked) == len(cands)
	return nil
}

// writeKeys adds the chosen host keys to dest.
func (z *wizard) writeKeys(dest string) error {
	for _, k := range z.keys {
		if err := transport.AddKnownHost(dest, k.addr, k.key); err != nil {
			return err
		}
		z.say("trusted %s %s for %s", k.addr, ssh.FingerprintSHA256(k.key), k.target)
	}
	z.keys = nil
	return nil
}

// firstRun collects and checks every target of the site and saves the
// result as a baseline. The scope must be the site's.
func (z *wizard) firstRun(name, note string) error {
	sc, err := z.o.currentScope()
	if err != nil {
		return err
	}
	inv, err := inventory.Load(z.o.inventoryFile())
	if err != nil {
		return err
	}
	if len(inv.Targets) == 0 {
		z.say("no targets yet: nothing to collect")
		return nil
	}
	z.say("\ncollecting facts and running checks on %d target(s), read-only...", len(inv.Targets))
	st, failed, err := z.o.liveState(z.ctx(), false, false, &runFlags{}, inv, inv.Targets, nil)
	if err != nil {
		return err
	}
	z.printRun(st)
	if name == "" || name == "-" {
		return nil
	}
	b := &drift.Baseline{Name: name, Note: note, Project: sc.Project, Site: sc.Site, CreatedAt: time.Now().UTC().Truncate(time.Second), State: *st}
	path, err := drift.SaveBaseline(sc.BaselinesDir(), b, false)
	if err != nil {
		return err
	}
	z.say("saved baseline %s in %s: %s", name, path, stateSummary(st))
	if failed {
		z.say("some targets could not be read; fix them, then nav baseline save %s --replace", name)
	}
	return nil
}

// printRun says, per target, how its checks came out.
func (z *wizard) printRun(st *drift.State) {
	type tally struct {
		n    map[module.Status]int
		errs []string
	}
	by := map[string]*tally{}
	var order []string
	get := func(t string) *tally {
		if by[t] == nil {
			by[t] = &tally{n: map[module.Status]int{}}
			order = append(order, t)
		}
		return by[t]
	}
	for _, r := range append(slices.Clone(st.Facts), st.Checks...) {
		if r.Target == "" {
			continue
		}
		tl := get(r.Target)
		if r.Error != "" && !slices.Contains(tl.errs, r.Error) {
			tl.errs = append(tl.errs, r.Error)
		}
		for _, c := range r.Checks {
			tl.n[c.Status]++
		}
	}
	var rows [][]string
	for _, t := range order {
		tl := by[t]
		var parts []string
		for _, s := range []module.Status{module.StatusFail, module.StatusWarn, module.StatusPass, module.StatusSkip} {
			if tl.n[s] > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", tl.n[s], s))
			}
		}
		rows = append(rows, []string{t, dash(strings.Join(parts, ", ")), dash(strings.Join(tl.errs, "; "))})
	}
	_ = output.Render(z.errw, output.Table, output.TableData{Head: []string{"target", "checks", "error"}, Body: rows})
}

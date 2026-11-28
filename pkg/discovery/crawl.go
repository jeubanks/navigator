// Package discovery finds devices next to the ones nav maps: it reads the
// neighbour tables in topology observations, decides which neighbours to
// map next within a scope, and turns the rest into inventory proposals.
// It sends no packets itself; nav discover maps the targets it names
// through the usual modules. The unauthenticated sweep (nav scan) comes
// later; see docs/network-discovery.md.
package discovery

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/topology"
)

// Scope is the set of networks crawl may contact. It is a hard boundary.
type Scope []netip.Prefix

// ParseScope reads CIDRs and single addresses.
func ParseScope(ss []string) (Scope, error) {
	var out Scope
	for _, s := range ss {
		for _, part := range strings.Split(s, ",") {
			if part = strings.TrimSpace(part); part == "" {
				continue
			}
			p, err := inventory.ParseAddrOrPrefix(part)
			if err != nil {
				return nil, err
			}
			out = append(out, p)
		}
	}
	return out, nil
}

// Contains reports whether addr is inside the scope.
func (s Scope) Contains(addr string) bool {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	a = a.Unmap()
	return slices.ContainsFunc(s, func(p netip.Prefix) bool { return p.Contains(a) })
}

func (s Scope) String() string {
	out := make([]string, len(s))
	for i, p := range s {
		out[i] = p.String()
	}
	return strings.Join(out, ", ")
}

// Connected is the default scope: the subnets the mapped devices have
// addresses on, IPv4 and global IPv6, never loopback or link-local, and
// never wider than a /16 (IPv4) or /48 (IPv6).
func Connected(obs []*topology.Observations) Scope {
	var out Scope
	for _, o := range obs {
		for _, a := range o.Addresses {
			p, err := netip.ParsePrefix(a.Address)
			if err != nil || p.Addr().IsLoopback() || p.Addr().IsLinkLocalUnicast() {
				continue
			}
			if p.Addr().Is4() && p.Bits() < 16 {
				p = netip.PrefixFrom(p.Addr(), 16)
			} else if p.Addr().Is6() && p.Bits() < 48 {
				p = netip.PrefixFrom(p.Addr(), 48)
			}
			p = p.Masked()
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
	})
	return out
}

// Candidate is one neighbour that no mapped observation describes,
// gathered from every table that heard it.
type Candidate struct {
	Name      string   `json:"name" yaml:"name"`
	Addresses []string `json:"addresses,omitempty" yaml:"addresses,omitempty"`
	MAC       string   `json:"mac,omitempty" yaml:"mac,omitempty"`
	// Platform is the inventory platform nav would read it with
	// (routeros or linux), or empty when nav has no module for it.
	Platform string         `json:"platform,omitempty" yaml:"platform,omitempty"`
	Kind     inventory.Kind `json:"kind,omitempty" yaml:"kind,omitempty"`
	// Vendor and Model are what the neighbour said about itself.
	Vendor  string   `json:"vendor,omitempty" yaml:"vendor,omitempty"`
	Model   string   `json:"model,omitempty" yaml:"model,omitempty"`
	SeenBy  []string `json:"seen_by" yaml:"seen_by"` // "<source> <port>"
	Methods []string `json:"methods,omitempty" yaml:"methods,omitempty"`
}

// Neighbors gathers the discovery neighbours in obs that are not
// themselves among obs, one Candidate per device (by identity, else MAC).
func Neighbors(obs []*topology.Observations) []Candidate {
	known := newKnown(obs)
	byKey := map[string]*Candidate{}
	var order []string
	for _, o := range obs {
		for _, n := range o.Neighbors {
			if known.has(n) {
				continue
			}
			key := normName(n.Identity)
			if key == "" {
				key = topology.NormalizeMAC(n.MAC)
			}
			if key == "" {
				key = n.Address
			}
			if key == "" {
				continue
			}
			c := byKey[key]
			if c == nil {
				c = &Candidate{Name: n.Identity}
				byKey[key] = c
				order = append(order, key)
			}
			c.Name = first(c.Name, first(n.Address, topology.NormalizeMAC(n.MAC)))
			c.MAC = first(c.MAC, topology.NormalizeMAC(n.MAC))
			c.Vendor = first(c.Vendor, n.Platform)
			c.Model = first(c.Model, n.Board)
			for _, a := range []string{n.Address, n.Address6} {
				if _, err := netip.ParseAddr(a); err == nil && !slices.Contains(c.Addresses, a) {
					c.Addresses = append(c.Addresses, a)
				}
			}
			seen := strings.TrimSpace(o.Source + " " + n.LocalInterface)
			if !slices.Contains(c.SeenBy, seen) {
				c.SeenBy = append(c.SeenBy, seen)
			}
			for _, m := range n.Methods {
				if !slices.Contains(c.Methods, m) {
					c.Methods = append(c.Methods, m)
				}
			}
			if c.Platform == "" {
				c.Platform, c.Kind = platformOf(n)
			}
		}
	}
	out := make([]Candidate, 0, len(order))
	for _, k := range order {
		out = append(out, *byKey[k])
	}
	return out
}

// platformOf guesses the inventory platform of a neighbour from what it
// says about itself. Only platforms nav has a module for are named.
func platformOf(n topology.Neighbor) (string, inventory.Kind) {
	desc := strings.ToLower(n.SystemDesc)
	switch {
	case strings.EqualFold(n.Platform, "MikroTik") || strings.Contains(desc, "routeros"):
		return "routeros", inventory.KindSwitch
	case strings.Contains(desc, "linux") && !hasCap(n, "wlan-ap", "wlan", "router") &&
		(n.Platform == "" || strings.Contains(strings.ToLower(n.Platform), "linux")):
		return "linux", inventory.KindHost
	}
	return "", ""
}

func hasCap(n topology.Neighbor, caps ...string) bool {
	return slices.ContainsFunc(n.Capabilities, func(c string) bool {
		return slices.ContainsFunc(caps, func(x string) bool { return strings.EqualFold(c, x) })
	})
}

// known indexes the devices obs describes.
type known struct {
	names, macs, addrs map[string]bool
}

func newKnown(obs []*topology.Observations) *known {
	k := &known{names: map[string]bool{}, macs: map[string]bool{}, addrs: map[string]bool{}}
	for _, o := range obs {
		k.names[normName(o.Device.Name)] = true
		k.names[normName(o.Source)] = true
		for _, m := range append([]string{o.Device.ChassisMAC}, o.Device.MACs...) {
			if m = topology.NormalizeMAC(m); m != "" {
				k.macs[m] = true
			}
		}
		for _, i := range o.Interfaces {
			if m := topology.NormalizeMAC(i.MAC); m != "" {
				k.macs[m] = true
			}
		}
		for _, a := range o.Addresses {
			if p, err := netip.ParsePrefix(a.Address); err == nil {
				k.addrs[p.Addr().String()] = true
			}
		}
	}
	delete(k.names, "")
	return k
}

func (k *known) has(n topology.Neighbor) bool {
	return k.names[normName(n.Identity)] || k.macs[topology.NormalizeMAC(n.MAC)] || (n.Address != "" && k.addrs[n.Address])
}

// Plan is what to do with a round of candidates.
type Plan struct {
	// Next are inventory targets to map in the next round: targets the
	// inventory already has, and new ones nav may log in to with
	// discovery credentials (Logins says which to try, in order).
	Next []Next
	// Proposals are devices nav has a module for but no target.
	Proposals []Proposal
	// Unsupported are neighbours nav has no module for. They stay on
	// the map only.
	Unsupported []Candidate
	// OutOfScope counts neighbours whose addresses are all outside the
	// scope (or that have none), and Ignored those in discovery.ignore.
	OutOfScope, Ignored int
}

// Next is a target to map, with the logins to try for a new one.
type Next struct {
	Target    inventory.Target
	Logins    []inventory.Login
	Candidate *Candidate // nil for a target already in the inventory
}

// Proposal is a device nav could add to the inventory.
type Proposal struct {
	Target    inventory.Target `json:"target" yaml:"target"`
	Candidate Candidate        `json:"candidate" yaml:"candidate"`
	// Mapped is true when nav logged in with a discovery credential;
	// Target.Credentials is then the one that worked.
	Mapped bool `json:"mapped" yaml:"mapped"`
	// Reason says why nav did not map it, when it did not.
	Reason string `json:"reason,omitempty" yaml:"reason,omitempty"`
}

// Planner decides what a crawl round does with its candidates.
type Planner struct {
	Inventory *inventory.Inventory
	Scope     Scope
	Ignore    Scope
	// Mapped holds the targets already mapped (or tried) in this crawl.
	Mapped map[string]bool
	// Network names the site label of proposals (none for "default"),
	// and Date is their discovered.at label, YYYY-MM-DD.
	Network string
	Date    string
}

// Plan sorts candidates into targets to map next, proposals and the
// rest. Within a candidate, the first address inside the scope is used.
func (p *Planner) Plan(cands []Candidate) Plan {
	var out Plan
	for i := range cands {
		c := cands[i]
		if slices.ContainsFunc(c.Addresses, p.Ignore.Contains) {
			out.Ignored++
			continue
		}
		addr := ""
		for _, a := range c.Addresses {
			if p.Scope.Contains(a) {
				addr = a
				break
			}
		}
		if t, ok := p.match(c); ok {
			if !p.Mapped[t.Name] && (addr != "" || p.Scope.Contains(hostOf(t.Address))) {
				out.Next = append(out.Next, Next{Target: t})
			} else if !p.Mapped[t.Name] {
				out.OutOfScope++
			}
			continue
		}
		if c.Platform == "" {
			out.Unsupported = append(out.Unsupported, c)
			continue
		}
		if addr == "" {
			out.OutOfScope++
			out.Proposals = append(out.Proposals, Proposal{Target: p.target(c, firstOr(c.Addresses)), Candidate: c, Reason: "no address inside the scope"})
			continue
		}
		t := p.target(c, addr)
		logins := p.Inventory.Discovery.Credentials[c.Platform]
		if len(logins) == 0 || p.Mapped[t.Name] {
			out.Proposals = append(out.Proposals, Proposal{Target: t, Candidate: c, Reason: "no discovery.credentials for " + c.Platform})
			continue
		}
		cc := c
		out.Next = append(out.Next, Next{Target: t, Logins: logins, Candidate: &cc})
	}
	return out
}

// match finds the inventory target a candidate is: by name, or by an
// address the target uses.
func (p *Planner) match(c Candidate) (inventory.Target, bool) {
	for _, t := range p.Inventory.Targets {
		if normName(t.Name) == normName(c.Name) && c.Name != "" {
			return t, true
		}
		if h := hostOf(t.Address); h != "" && slices.Contains(c.Addresses, h) {
			return t, true
		}
	}
	return inventory.Target{}, false
}

// target is the inventory entry nav would propose for c.
func (p *Planner) target(c Candidate, addr string) inventory.Target {
	t := inventory.Target{
		Name: p.uniqueName(c.Name), Kind: c.Kind, Platform: c.Platform, Address: addr,
		Groups: []string{"discovered"},
		Labels: map[string]string{"discovered.at": p.Date},
	}
	if len(c.SeenBy) > 0 {
		t.Labels["discovered.by"], _, _ = strings.Cut(c.SeenBy[0], " ")
	}
	if p.Network != "" && p.Network != "default" {
		t.Labels["site"] = p.Network
	}
	return t
}

// uniqueName returns name, or name-2, name-3... when an inventory target
// already uses it for another device.
func (p *Planner) uniqueName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "discovered"
	}
	taken := func(n string) bool {
		return slices.ContainsFunc(p.Inventory.Targets, func(t inventory.Target) bool { return strings.EqualFold(t.Name, n) })
	}
	out := name
	for i := 2; taken(out); i++ {
		out = fmt.Sprintf("%s-%d", name, i)
	}
	return out
}

// hostOf strips a port from an address ("10.0.0.1:8443", "[::1]:22").
func hostOf(addr string) string {
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return ap.Addr().String()
	}
	return addr
}

func firstOr(ss []string) string {
	if len(ss) > 0 {
		return ss[0]
	}
	return ""
}

func first(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// normName lower-cases a host name and strips its domain (an IP address
// stays whole).
func normName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if _, err := netip.ParseAddr(s); err == nil {
		return s
	}
	if i := strings.IndexByte(s, '.'); i > 0 {
		s = s[:i]
	}
	return s
}

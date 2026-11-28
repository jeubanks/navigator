package topology

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Confidence says how a link is known.
type Confidence string

// Link confidence levels, strongest first. See docs/network-discovery.md.
const (
	// Confirmed: both ends report each other, or one end reports it and the
	// other end's port and MAC agree.
	Confirmed Confidence = "confirmed"
	// Reported: only one managed end reports the neighbour.
	Reported Confidence = "reported"
	// Inferred: a host's MAC is learned on an edge port (FDB), or several
	// unmanaged MACs share one edge port (an unmanaged segment).
	Inferred Confidence = "inferred"
	// Assumed: a host is known (ARP) but no switch shows where it plugs in.
	Assumed Confidence = "assumed"
)

// LinkKind is the kind of a link.
type LinkKind string

// Link kinds.
const (
	LinkPhysical LinkKind = "physical"
	LinkLAG      LinkKind = "lag"
	LinkSegment  LinkKind = "segment" // to an unmanaged segment of several hosts
	LinkLogical  LinkKind = "logical" // an L3 adjacency with no known port
)

// Endpoint is one end of a link. Unknown fields are empty.
type Endpoint struct {
	Device    string `json:"device,omitempty" yaml:"device,omitempty"`
	Interface string `json:"interface,omitempty" yaml:"interface,omitempty"`
	MAC       string `json:"mac,omitempty" yaml:"mac,omitempty"`
	Address   string `json:"address,omitempty" yaml:"address,omitempty"`
	Managed   bool   `json:"managed,omitempty" yaml:"managed,omitempty"`
}

// Evidence says where a link came from.
type Evidence struct {
	Source string    `json:"source" yaml:"source"` // target name
	Method string    `json:"method" yaml:"method"` // lldp, mndp, cdp, fdb, arp
	Detail string    `json:"detail,omitempty" yaml:"detail,omitempty"`
	Seen   time.Time `json:"seen" yaml:"seen"`
}

// Link is an edge of the map with its confidence and evidence.
type Link struct {
	A          Endpoint   `json:"a" yaml:"a"`
	B          Endpoint   `json:"b" yaml:"b"`
	Kind       LinkKind   `json:"kind" yaml:"kind"`
	Confidence Confidence `json:"confidence" yaml:"confidence"`
	VLANs      []int      `json:"vlans,omitempty" yaml:"vlans,omitempty"`
	// Hosts lists the devices behind a segment link.
	Hosts    []Endpoint `json:"hosts,omitempty" yaml:"hosts,omitempty"`
	Evidence []Evidence `json:"evidence" yaml:"evidence"`
}

// Links derives the links that a set of observations supports and labels
// each with its confidence:
//
//   - A discovery neighbour is confirmed when the other end is also observed
//     and reports this device back (or its named port has the neighbour's
//     MAC), and reported otherwise.
//   - On an edge port (no switch or router neighbour, not a managed
//     device's port) the FDB gives an inferred link: to the host when the
//     port has learned exactly one MAC, else to an unmanaged segment.
//   - A host in an ARP table with no link from the rules above is assumed
//     to hang off the interface it was resolved on.
//
// Device identity across observations uses the identity name, then MACs,
// then addresses; full merge into devices happens in the snapshot builder.
func Links(obs []*Observations) []Link {
	ix := newIndex(obs)
	var links []Link
	linked := map[string]bool{} // MACs that already have a link

	// Neighbour links, paired across observations.
	type nkey struct{ a, b string }
	done := map[nkey]bool{}
	for oi, o := range obs {
		for _, n := range o.Neighbors {
			a := Endpoint{Device: o.Device.Name, Interface: n.LocalInterface, Managed: true}
			b := Endpoint{Device: n.Identity, Interface: n.RemoteInterface, MAC: NormalizeMAC(n.MAC), Address: n.Address}
			ev := neighborEvidence(o, n)
			conf := Reported
			peer := ix.find(n.Identity, n.MAC, n.Address)
			if peer >= 0 && peer != oi {
				p := obs[peer]
				b.Device, b.Managed = p.Device.Name, true
				if back, ok := reportsBack(p, o, n.RemoteInterface); ok {
					conf = Confirmed
					if b.Interface == "" {
						b.Interface = back.LocalInterface
					}
					if a.Interface != back.RemoteInterface && back.RemoteInterface != "" && a.Interface == "" {
						a.Interface = back.RemoteInterface
					}
					ev = append(ev, neighborEvidence(p, back)...)
				} else if portHasMAC(p, n.RemoteInterface, b.MAC) {
					conf = Confirmed
					ev = append(ev, Evidence{Source: p.Source, Method: "interface", Detail: fmt.Sprintf("%s has MAC %s", n.RemoteInterface, b.MAC), Seen: p.Seen})
				}
				k1 := nkey{a.Device + "|" + a.Interface, b.Device + "|" + b.Interface}
				k2 := nkey{k1.b, k1.a}
				if done[k1] || done[k2] {
					continue
				}
				done[k1] = true
			}
			if b.MAC != "" {
				linked[b.MAC] = true
			}
			links = append(links, Link{A: a, B: b, Kind: ix.kind(oi, n.LocalInterface), Confidence: conf, Evidence: ev})
		}
	}

	// FDB inference on edge ports.
	for oi, o := range obs {
		uplink := uplinkPorts(ix, oi)
		type port struct{ bridge, name string }
		macs := map[port][]FDBEntry{}
		for _, e := range o.FDB {
			mac := NormalizeMAC(e.MAC)
			if e.Local || mac == "" || !unicast(mac) || ix.managedMAC[mac] || uplink[e.Interface] || e.Interface == e.Bridge {
				continue
			}
			p := port{e.Bridge, e.Interface}
			if !slices.ContainsFunc(macs[p], func(x FDBEntry) bool { return NormalizeMAC(x.MAC) == mac }) {
				e.MAC = mac
				macs[p] = append(macs[p], e)
			}
		}
		ports := make([]port, 0, len(macs))
		for p := range macs {
			ports = append(ports, p)
		}
		slices.SortFunc(ports, func(x, y port) int { return cmp.Compare(x.name, y.name) })
		for _, p := range ports {
			es := macs[p]
			a := Endpoint{Device: o.Device.Name, Interface: p.name, Managed: true}
			var vlans []int
			var hosts []Endpoint
			for _, e := range es {
				if e.VLAN > 0 && !slices.Contains(vlans, e.VLAN) {
					vlans = append(vlans, e.VLAN)
				}
				hosts = append(hosts, Endpoint{MAC: e.MAC, Address: ix.ipOf[e.MAC]})
				linked[e.MAC] = true
			}
			slices.Sort(vlans)
			slices.SortFunc(hosts, func(x, y Endpoint) int { return cmp.Compare(x.MAC, y.MAC) })
			ev := []Evidence{{Source: o.Source, Method: "fdb", Detail: fmt.Sprintf("%d MAC(s) learned on %s", len(es), p.name), Seen: o.Seen}}
			if len(hosts) == 1 {
				links = append(links, Link{A: a, B: hosts[0], Kind: ix.kind(oi, p.name), Confidence: Inferred, VLANs: vlans, Evidence: ev})
				continue
			}
			seg := Endpoint{Device: fmt.Sprintf("unmanaged segment (%s %s)", o.Device.Name, p.name)}
			links = append(links, Link{A: a, B: seg, Kind: LinkSegment, Confidence: Inferred, VLANs: vlans, Hosts: hosts, Evidence: ev})
		}
	}

	// ARP-only hosts.
	for _, o := range obs {
		for _, e := range o.ARP {
			mac := NormalizeMAC(e.MAC)
			if mac == "" || !e.Complete || linked[mac] || ix.managedMAC[mac] {
				continue
			}
			linked[mac] = true
			links = append(links, Link{
				A:          Endpoint{Device: o.Device.Name, Interface: e.Interface, Managed: true},
				B:          Endpoint{MAC: mac, Address: e.IP},
				Kind:       LinkLogical,
				Confidence: Assumed,
				Evidence:   []Evidence{{Source: o.Source, Method: "arp", Detail: e.IP + " on " + e.Interface, Seen: o.Seen}},
			})
		}
	}
	return links
}

func neighborEvidence(o *Observations, n Neighbor) []Evidence {
	var ev []Evidence
	for _, m := range n.Methods {
		d := n.LocalInterface + " hears " + n.Identity
		if n.RemoteInterface != "" {
			d += " " + n.RemoteInterface
		}
		ev = append(ev, Evidence{Source: o.Source, Method: m, Detail: d, Seen: o.Seen})
	}
	return ev
}

// reportsBack finds the neighbour entry in p that points at o, on p's port
// remote when that is known.
func reportsBack(p, o *Observations, remote string) (Neighbor, bool) {
	oi := newIndex([]*Observations{o})
	for _, n := range p.Neighbors {
		if remote != "" && !sameInterface(n.LocalInterface, remote) {
			continue
		}
		if oi.find(n.Identity, n.MAC, n.Address) == 0 {
			return n, true
		}
	}
	return Neighbor{}, false
}

func portHasMAC(p *Observations, name, mac string) bool {
	if name == "" || mac == "" {
		return false
	}
	for _, i := range p.Interfaces {
		if sameInterface(i.Name, name) && NormalizeMAC(i.MAC) == mac {
			return true
		}
	}
	return false
}

// uplinkPorts are ports of obs[oi] with a switch or router neighbour, or a
// neighbour that is itself observed. Their FDB says nothing about where a
// host plugs in.
func uplinkPorts(ix *index, oi int) map[string]bool {
	up := map[string]bool{}
	for _, n := range ix.obs[oi].Neighbors {
		if ix.find(n.Identity, n.MAC, n.Address) >= 0 || infraCaps(n) {
			up[n.LocalInterface] = true
		}
	}
	// A LAG's members carry the LAG's FDB; mark both.
	for _, i := range ix.obs[oi].Interfaces {
		if up[i.Name] {
			for _, m := range i.Members {
				up[m] = true
			}
		}
		for _, m := range i.Members {
			if up[m] {
				up[i.Name] = true
			}
		}
	}
	return up
}

func infraCaps(n Neighbor) bool {
	for _, c := range n.Capabilities {
		switch strings.ToLower(c) {
		case "bridge", "router", "switch", "wlan-ap", "wlan":
			return true
		}
	}
	return strings.EqualFold(n.Platform, "MikroTik")
}

func unicast(mac string) bool {
	// The low bit of the first octet marks multicast and broadcast.
	b := mac[1]
	odd := strings.IndexByte("13579bdf", b) >= 0
	return !odd
}

// index looks up observations by identity, MAC and address.
type index struct {
	obs        []*Observations
	byName     map[string]int
	byMAC      map[string]int
	byAddr     map[string]int
	managedMAC map[string]bool
	ipOf       map[string]string // MAC to IP from every ARP table
}

func newIndex(obs []*Observations) *index {
	ix := &index{obs: obs, byName: map[string]int{}, byMAC: map[string]int{}, byAddr: map[string]int{}, managedMAC: map[string]bool{}, ipOf: map[string]string{}}
	for i, o := range obs {
		if n := normName(o.Device.Name); n != "" {
			ix.byName[n] = i
		}
		if n := normName(o.Source); n != "" {
			if _, ok := ix.byName[n]; !ok {
				ix.byName[n] = i
			}
		}
		add := func(mac string) {
			if m := NormalizeMAC(mac); m != "" {
				ix.byMAC[m] = i
				ix.managedMAC[m] = true
			}
		}
		add(o.Device.ChassisMAC)
		for _, m := range o.Device.MACs {
			add(m)
		}
		for _, in := range o.Interfaces {
			add(in.MAC)
		}
		for _, e := range o.FDB {
			if e.Local {
				add(e.MAC)
			}
		}
		for _, a := range o.Addresses {
			if p, err := netip.ParsePrefix(a.Address); err == nil {
				ix.byAddr[p.Addr().String()] = i
			}
		}
		for _, e := range o.ARP {
			if m := NormalizeMAC(e.MAC); m != "" && e.IP != "" {
				if _, ok := ix.ipOf[m]; !ok {
					ix.ipOf[m] = e.IP
				}
			}
		}
	}
	return ix
}

// find returns the observation for a device with the given identity, MAC or
// address, or -1.
func (ix *index) find(name, mac, addr string) int {
	if i, ok := ix.byName[normName(name)]; ok && normName(name) != "" {
		return i
	}
	if i, ok := ix.byMAC[NormalizeMAC(mac)]; ok {
		return i
	}
	if i, ok := ix.byAddr[addr]; ok && addr != "" {
		return i
	}
	return -1
}

func (ix *index) kind(oi int, name string) LinkKind {
	for _, i := range ix.obs[oi].Interfaces {
		if i.Name != name {
			continue
		}
		if len(i.Members) > 0 {
			return LinkLAG
		}
		if i.Type == "vlan" || i.Type == "bridge" {
			return LinkLogical // heard on an L3 interface; the port is unknown
		}
	}
	return LinkPhysical
}

// normName lower-cases a host name and strips its domain.
func normName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.IndexByte(s, '.'); i > 0 {
		if _, err := netip.ParseAddr(s); err != nil {
			s = s[:i]
		}
	}
	return s
}

// sameInterface compares interface names ignoring case and spaces.
func sameInterface(a, b string) bool {
	norm := func(s string) string { return strings.ToLower(strings.ReplaceAll(s, " ", "")) }
	return norm(a) == norm(b)
}

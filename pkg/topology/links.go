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
	Hosts []Endpoint `json:"hosts,omitempty" yaml:"hosts,omitempty"`
	// Members lists the port pairs of a LAG link.
	Members  []LinkMember `json:"members,omitempty" yaml:"members,omitempty"`
	Evidence []Evidence   `json:"evidence" yaml:"evidence"`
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
	linked := map[string]bool{}    // MACs that already have a link
	neighbors := map[[2]int]bool{} // observation pairs a discovery protocol links

	// Neighbour links, paired across observations.
	type nkey struct{ a, b string }
	done := map[nkey]bool{}
	for oi, o := range obs {
		for _, n := range o.Neighbors {
			a := Endpoint{Device: o.Device.Name, Interface: n.LocalInterface, Managed: true}
			b := Endpoint{Device: n.Identity, Interface: remotePort(n, nil), MAC: NormalizeMAC(n.MAC), Address: n.Address}
			ev := neighborEvidence(o, n)
			conf := Reported
			peer := ix.find(n.Identity, n.MAC, n.Address)
			if peer >= 0 && peer != oi {
				p := obs[peer]
				neighbors[pair(oi, peer)] = true
				b.Device, b.Managed = p.Device.Name, true
				b.Interface = remotePort(n, p)
				n.RemoteInterface = b.Interface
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
				k1 := nkey{a.Device + "|" + normInterface(a.Interface), b.Device + "|" + normInterface(b.Interface)}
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

	// FDB inference on edge ports. A MAC learned on edge ports of several
	// switches is placed on the port with the fewest MACs, which is the
	// one nearest the host. A managed device that no discovery protocol
	// links to (a Linux host without lldpd) is placed the same way.
	type port struct {
		oi           int
		bridge, name string
	}
	portMACs := map[port][]FDBEntry{}
	// behindMACs holds MACs learned on an uplink to a neighbour nav does
	// not read: the host is somewhere behind that neighbour.
	behindMACs := map[port][]FDBEntry{}
	behindPeer := map[port]Neighbor{}
	for oi, o := range obs {
		uplink := uplinkPorts(ix, oi)
		toUnread := map[string]Neighbor{}
		for _, n := range o.Neighbors {
			if ix.find(n.Identity, n.MAC, n.Address) < 0 && infraCaps(n) && !isLogical(o, n.LocalInterface) {
				if _, ok := toUnread[n.LocalInterface]; !ok {
					toUnread[n.LocalInterface] = n
				}
			}
		}
		for _, e := range o.FDB {
			mac := NormalizeMAC(e.MAC)
			if e.Local || mac == "" || !unicast(mac) || e.Interface == e.Bridge {
				continue
			}
			if owner, ok := ix.byMAC[mac]; ok && (owner == oi || neighbors[pair(oi, owner)]) {
				if owner == oi && e.Dynamic && !portHasMAC(o, e.Interface, mac) {
					// Its own MAC learned on a port: a loop sign. Build
					// keeps it as a self link for topology.loop.
					links = append(links, Link{
						A: Endpoint{Device: o.Device.Name, Interface: e.Interface, Managed: true}, B: Endpoint{Device: o.Device.Name, MAC: mac, Managed: true},
						Kind: LinkPhysical, Confidence: Inferred,
						Evidence: []Evidence{{Source: o.Source, Method: "fdb", Detail: fmt.Sprintf("own MAC %s learned on %s", mac, e.Interface), Seen: o.Seen}},
					})
				}
				continue // its own MAC, or a device it already links to
			}
			p := port{oi, e.Bridge, e.Interface}
			if uplink[e.Interface] {
				n, ok := toUnread[e.Interface]
				if !ok || NormalizeMAC(n.MAC) == mac {
					continue
				}
				if !slices.ContainsFunc(behindMACs[p], func(x FDBEntry) bool { return x.MAC == mac }) {
					e.MAC = mac
					behindMACs[p] = append(behindMACs[p], e)
					behindPeer[p] = n
				}
				continue
			}
			if !slices.ContainsFunc(portMACs[p], func(x FDBEntry) bool { return x.MAC == mac }) {
				e.MAC = mac
				portMACs[p] = append(portMACs[p], e)
			}
		}
	}
	// hostsOn counts the hosts on a port; a managed device's MACs count once.
	hostsOn := func(p port) int {
		seen := map[string]bool{}
		for _, e := range portMACs[p] {
			k := e.MAC
			if owner, ok := ix.byMAC[e.MAC]; ok {
				k = fmt.Sprint("dev", owner)
			}
			seen[k] = true
		}
		return len(seen)
	}
	allPorts := make([]port, 0, len(portMACs))
	for p := range portMACs {
		allPorts = append(allPorts, p)
	}
	slices.SortFunc(allPorts, func(x, y port) int {
		return cmp.Or(cmp.Compare(x.oi, y.oi), cmp.Compare(x.bridge, y.bridge), compareInterfaces(x.name, y.name))
	})
	best := map[string]port{} // MAC to the port it is placed on
	for _, p := range allPorts {
		for _, e := range portMACs[p] {
			if cur, ok := best[e.MAC]; !ok || hostsOn(p) < hostsOn(cur) {
				best[e.MAC] = p
			}
		}
	}
	for _, p := range allPorts {
		o := obs[p.oi]
		a := Endpoint{Device: o.Device.Name, Interface: p.name, Managed: true}
		var vlans []int
		var hosts []Endpoint
		seenDev := map[int]bool{}
		n := 0
		for _, e := range portMACs[p] {
			if best[e.MAC] != p {
				continue
			}
			n++
			if e.VLAN > 0 && !slices.Contains(vlans, e.VLAN) {
				vlans = append(vlans, e.VLAN)
			}
			linked[e.MAC] = true
			if owner, ok := ix.byMAC[e.MAC]; ok {
				if seenDev[owner] {
					continue
				}
				seenDev[owner] = true
				hosts = append(hosts, Endpoint{Device: obs[owner].Device.Name, MAC: e.MAC, Address: ix.ipOf[e.MAC], Managed: true})
				continue
			}
			hosts = append(hosts, Endpoint{MAC: e.MAC, Address: ix.ipOf[e.MAC]})
		}
		if len(hosts) == 0 {
			continue
		}
		slices.Sort(vlans)
		slices.SortFunc(hosts, func(x, y Endpoint) int { return cmp.Or(cmp.Compare(x.Device, y.Device), cmp.Compare(x.MAC, y.MAC)) })
		ev := []Evidence{{Source: o.Source, Method: "fdb", Detail: fmt.Sprintf("%d MAC(s) learned on %s", n, p.name), Seen: o.Seen}}
		if len(hosts) == 1 {
			links = append(links, Link{A: a, B: hosts[0], Kind: ix.kind(p.oi, p.name), Confidence: Inferred, VLANs: vlans, Evidence: ev})
			continue
		}
		seg := Endpoint{Device: SegmentName(o.Device.Name, p.name)}
		links = append(links, Link{A: a, B: seg, Kind: LinkSegment, Confidence: Inferred, VLANs: vlans, Hosts: hosts, Evidence: ev})
	}

	// Hosts behind a neighbour nav does not read, placed on that
	// neighbour with no port. A MAC on several such uplinks goes to the
	// one with the fewest MACs.
	upPorts := make([]port, 0, len(behindMACs))
	for p := range behindMACs {
		upPorts = append(upPorts, p)
	}
	slices.SortFunc(upPorts, func(x, y port) int {
		return cmp.Or(cmp.Compare(x.oi, y.oi), cmp.Compare(x.bridge, y.bridge), compareInterfaces(x.name, y.name))
	})
	behind := map[string]port{}
	for _, p := range upPorts {
		for _, e := range behindMACs[p] {
			if _, placed := best[e.MAC]; placed {
				continue
			}
			if cur, ok := behind[e.MAC]; !ok || len(behindMACs[p]) < len(behindMACs[cur]) {
				behind[e.MAC] = p
			}
		}
	}
	for _, p := range upPorts {
		o, n := obs[p.oi], behindPeer[p]
		a := Endpoint{Device: n.Identity, MAC: NormalizeMAC(n.MAC), Address: n.Address}
		seenDev := map[int]bool{}
		for _, e := range behindMACs[p] {
			if behind[e.MAC] != p || linked[e.MAC] {
				continue
			}
			linked[e.MAC] = true
			b := Endpoint{MAC: e.MAC, Address: ix.ipOf[e.MAC]}
			if owner, ok := ix.byMAC[e.MAC]; ok {
				if seenDev[owner] {
					continue
				}
				seenDev[owner] = true
				b.Device, b.Managed = obs[owner].Device.Name, true
			}
			var vlans []int
			if e.VLAN > 0 {
				vlans = []int{e.VLAN}
			}
			links = append(links, Link{A: a, B: b, Kind: LinkPhysical, Confidence: Inferred, VLANs: vlans, Evidence: []Evidence{{
				Source: o.Source, Method: "fdb",
				Detail: fmt.Sprintf("learned on %s %s, toward %s", o.Device.Name, p.name, n.Identity), Seen: o.Seen,
			}}})
		}
	}

	// ARP-only hosts.
	for _, o := range obs {
		if o.Device.Role == RoleHost {
			continue // a host's neighbour table says nothing about where others plug in
		}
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
	// A LAG's members carry the LAG's FDB; mark both. A VLAN interface on
	// an uplink (a Linux host's bond0.100 in a bridge) is an uplink too.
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
	for _, i := range ix.obs[oi].Interfaces {
		if i.Parent != "" && up[i.Parent] {
			up[i.Name] = true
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
				ix.ipOf[m] = betterIP(ix.ipOf[m], e.IP)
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

// isLogical reports whether name is a VLAN or bridge interface of o.
func isLogical(o *Observations, name string) bool {
	for _, i := range o.Interfaces {
		if i.Name == name && (i.Type == "vlan" || i.Type == "bridge") {
			return true
		}
	}
	return false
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
func sameInterface(a, b string) bool { return normInterface(a) == normInterface(b) }

func normInterface(s string) string { return strings.ToLower(strings.ReplaceAll(s, " ", "")) }

// compareInterfaces orders interface names naturally (ether2 before ether10).
func compareInterfaces(a, b string) int {
	for a != "" && b != "" {
		da, db := digitsPrefix(a), digitsPrefix(b)
		if da != "" && db != "" {
			if c := cmp.Compare(len(strings.TrimLeft(da, "0")), len(strings.TrimLeft(db, "0"))); c != 0 {
				return c
			}
			if c := cmp.Compare(strings.TrimLeft(da, "0"), strings.TrimLeft(db, "0")); c != 0 {
				return c
			}
			a, b = a[len(da):], b[len(db):]
			continue
		}
		if a[0] != b[0] {
			return cmp.Compare(a[0], b[0])
		}
		a, b = a[1:], b[1:]
	}
	return cmp.Compare(len(a), len(b))
}

func digitsPrefix(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}

// remotePort cleans the remote port name a neighbour reports. RouterOS
// sends "<bridge>/<port>" for ports in a bridge; the port alone is what
// the other end calls it. peer, when observed, decides by its bridges;
// otherwise only MikroTik neighbours are cleaned, so names such as Cisco's
// Gi1/0/1 stay whole.
func remotePort(n Neighbor, peer *Observations) string {
	name := n.RemoteInterface
	br, rest, ok := strings.Cut(name, "/")
	if !ok || rest == "" {
		return name
	}
	if peer == nil {
		if strings.EqualFold(n.Platform, "MikroTik") {
			return rest
		}
		return name
	}
	for _, i := range peer.Interfaces {
		if sameInterface(i.Name, br) && (i.Type == "bridge" || isBridgeOf(peer, i.Name)) {
			return rest
		}
		if sameInterface(i.Name, name) {
			return name // the peer really has a port by the full name
		}
	}
	return name
}

func isBridgeOf(o *Observations, name string) bool {
	for _, i := range o.Interfaces {
		if sameInterface(i.Bridge, name) {
			return true
		}
	}
	return false
}

func pair(a, b int) [2]int {
	if a > b {
		a, b = b, a
	}
	return [2]int{a, b}
}

// SegmentName names the unmanaged segment behind a switch port.
func SegmentName(device, port string) string {
	return fmt.Sprintf("unmanaged segment (%s %s)", device, port)
}

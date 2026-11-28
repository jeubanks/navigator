package topology

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// Finding is the outcome of one topology check. Status uses the same words
// as module check results: pass, skip, warn or fail. Device is the device
// the finding is about (its first inventory target when it has one), or
// empty for a finding about the whole map.
type Finding struct {
	ID      string         `json:"id" yaml:"id"`
	Status  string         `json:"status" yaml:"status"`
	Device  string         `json:"device" yaml:"device"`
	Message string         `json:"message" yaml:"message"`
	Details map[string]any `json:"details,omitempty" yaml:"details,omitempty"`
}

// Topology check IDs. See docs/network-discovery.md.
const (
	CheckLoop             = "topology.loop"
	CheckNativeVLAN       = "topology.native-vlan-mismatch"
	CheckVLAN             = "topology.vlan-mismatch"
	CheckDuplex           = "topology.duplex-mismatch"
	CheckSpeed            = "topology.speed-mismatch"
	CheckMTU              = "topology.mtu-mismatch"
	CheckOneSidedNeighbor = "topology.one-sided-neighbor"
	CheckLAGIncomplete    = "topology.lag-incomplete"
	CheckNewDevice        = "topology.new-device"
)

// Finding statuses.
const (
	statusPass = "pass"
	statusSkip = "skip"
	statusWarn = "warn"
	statusFail = "fail"
)

// CheckOptions tune Check.
type CheckOptions struct {
	// Previous, when set, turns on topology.new-device: devices on the map
	// that Previous does not have are reported.
	Previous *Snapshot
}

// Check runs the topology checks over a snapshot. Every check reports at
// least one finding: its problems, else a pass, else a skip when the map
// holds nothing it can judge. A value that is not known on both ends of a
// link is never reported as a mismatch.
func Check(s *Snapshot, opt CheckOptions) []Finding {
	c := &checker{s: s, devs: map[string]*Device{}}
	for i := range s.Devices {
		c.devs[s.Devices[i].ID] = &s.Devices[i]
	}
	var out []Finding
	out = append(out, c.loops()...)
	out = append(out, c.linkChecks()...)
	out = append(out, c.oneSided()...)
	out = append(out, c.lags()...)
	out = append(out, c.hostUplinks()...)
	out = append(out, c.duplicateIPs()...)
	if opt.Previous != nil {
		out = append(out, c.newDevices(opt.Previous)...)
	}
	return out
}

type checker struct {
	s    *Snapshot
	devs map[string]*Device
}

// who names a device for a finding: its first target, else its label.
func (c *checker) who(id string) string {
	d := c.devs[id]
	if d == nil {
		return id
	}
	if len(d.Targets) > 0 {
		return d.Targets[0]
	}
	return d.Label()
}

func (c *checker) label(id string) string {
	if d := c.devs[id]; d != nil {
		return d.Label()
	}
	return id
}

func (c *checker) iface(dev, name string) (Interface, bool) {
	d := c.devs[dev]
	if d == nil || name == "" {
		return Interface{}, false
	}
	for _, i := range d.Interfaces {
		if sameInterface(i.Name, name) {
			return i, true
		}
	}
	return Interface{}, false
}

func (c *checker) managed(id string) bool {
	d := c.devs[id]
	return d != nil && d.Managed
}

func end(dev, port string) string {
	if port == "" {
		return dev
	}
	return dev + " " + port
}

// loops reports self links (a device hearing itself, or learning its own
// MAC on a port) and rings of links that spanning tree does not block.
func (c *checker) loops() []Finding {
	var out []Finding
	for _, l := range c.s.SelfLinks {
		i, _ := c.iface(l.A.Device, l.A.Interface)
		var how []string
		for _, e := range l.Evidence {
			how = append(how, e.Method+": "+e.Detail)
		}
		det := map[string]any{"port": l.A.Interface, "evidence": how}
		if i.STPState == "blocking" {
			out = append(out, Finding{ID: CheckLoop, Status: statusPass, Device: c.who(l.A.Device),
				Message: fmt.Sprintf("%s hears itself on %s, which spanning tree blocks", c.label(l.A.Device), l.A.Interface), Details: det})
			continue
		}
		msg := fmt.Sprintf("%s hears its own discovery frames on %s (layer 2 loop)", c.label(l.A.Device), l.A.Interface)
		if slices.ContainsFunc(l.Evidence, func(e Evidence) bool { return e.Method == "fdb" }) {
			msg = fmt.Sprintf("%s learns its own MAC %s on %s (layer 2 loop)", c.label(l.A.Device), l.B.MAC, l.A.Interface)
		}
		out = append(out, Finding{ID: CheckLoop, Status: statusFail, Device: c.who(l.A.Device), Message: msg, Details: det})
	}

	for _, ring := range c.rings() {
		var names []string
		for _, id := range ring.devices {
			names = append(names, c.label(id))
		}
		var blocked, unknown, open []string
		for _, l := range ring.links {
			for _, e := range []Endpoint{l.A, l.B} {
				i, ok := c.iface(e.Device, e.Interface)
				p := end(c.label(e.Device), e.Interface)
				switch {
				case !ok || i.STPState == "":
					unknown = append(unknown, p)
				case i.STPState == "blocking" || i.STPState == "disabled":
					blocked = append(blocked, p)
				default:
					open = append(open, p)
				}
			}
		}
		det := map[string]any{"devices": names, "links": len(ring.links)}
		f := Finding{ID: CheckLoop, Device: c.who(ring.devices[0]), Details: det}
		desc := strings.Join(names, ", ")
		switch {
		case len(blocked) > 0:
			f.Status = statusPass
			f.Message = fmt.Sprintf("redundant links between %s; spanning tree blocks %s", desc, strings.Join(blocked, ", "))
			det["blocking"] = blocked
		case len(unknown) == 0:
			f.Status = statusFail
			f.Message = fmt.Sprintf("links between %s form a loop and no port on it blocks (forwarding or no STP: %s)", desc, strings.Join(open, ", "))
			det["forwarding"] = open
		default:
			f.Status = statusWarn
			f.Message = fmt.Sprintf("links between %s form a loop; no port is known to block it (STP state unknown on %s)", desc, strings.Join(unknown, ", "))
			det["unknown"] = unknown
		}
		out = append(out, f)
	}
	if len(out) == 0 {
		return []Finding{{ID: CheckLoop, Status: statusPass, Device: "", Message: "no device hears itself and the links form no loop"}}
	}
	return out
}

type ring struct {
	devices []string
	links   []Link
}

// rings finds the parts of the map where links form a cycle: the links
// that are not bridges of the graph, grouped by the devices they join.
// Two links between the same two devices (not a LAG) are a cycle too.
func (c *checker) rings() []ring {
	type edge struct {
		a, b string
		i    int
	}
	var edges []edge
	adj := map[string][]int{}
	for i, l := range c.s.Links {
		if l.Kind == LinkLogical || l.Kind == LinkSegment || l.A.Device == "" || l.B.Device == "" {
			continue
		}
		// A host placed behind an unread neighbour has no port on either
		// end; it is a leaf and cannot close a cycle on its own.
		edges = append(edges, edge{l.A.Device, l.B.Device, i})
		adj[l.A.Device] = append(adj[l.A.Device], len(edges)-1)
		adj[l.B.Device] = append(adj[l.B.Device], len(edges)-1)
	}
	// Tarjan's bridge finding, iterative over a multigraph: an edge is in
	// a cycle when it is not a bridge.
	disc, low := map[string]int{}, map[string]int{}
	bridge := make([]bool, len(edges))
	t := 0
	nodes := make([]string, 0, len(adj))
	for n := range adj {
		nodes = append(nodes, n)
	}
	slices.Sort(nodes)
	type frame struct {
		node   string
		parent int // edge index used to enter, -1 at the root
		next   int
	}
	for _, root := range nodes {
		if _, ok := disc[root]; ok {
			continue
		}
		t++
		disc[root], low[root] = t, t
		stack := []frame{{root, -1, 0}}
		for len(stack) > 0 {
			f := &stack[len(stack)-1]
			if f.next < len(adj[f.node]) {
				ei := adj[f.node][f.next]
				f.next++
				if ei == f.parent {
					continue
				}
				e := edges[ei]
				other := e.a
				if other == f.node {
					other = e.b
				}
				if _, seen := disc[other]; seen {
					low[f.node] = min(low[f.node], disc[other])
					continue
				}
				t++
				disc[other], low[other] = t, t
				stack = append(stack, frame{other, ei, 0})
				continue
			}
			stack = stack[:len(stack)-1]
			if len(stack) > 0 {
				p := stack[len(stack)-1].node
				low[p] = min(low[p], low[f.node])
				if low[f.node] > disc[p] {
					bridge[f.parent] = true
				}
			}
		}
	}
	// Group the cycle edges by connected devices.
	parent := map[string]string{}
	var find func(string) string
	find = func(x string) string {
		if parent[x] == "" || parent[x] == x {
			parent[x] = x
			return x
		}
		parent[x] = find(parent[x])
		return parent[x]
	}
	for i, e := range edges {
		if !bridge[i] {
			ra, rb := find(e.a), find(e.b)
			if ra != rb {
				parent[max(ra, rb)] = min(ra, rb)
			}
		}
	}
	groups := map[string]*ring{}
	for i, e := range edges {
		if bridge[i] {
			continue
		}
		r := find(e.a)
		g := groups[r]
		if g == nil {
			g = &ring{}
			groups[r] = g
		}
		g.links = append(g.links, c.s.Links[e.i])
		for _, d := range []string{e.a, e.b} {
			if !slices.Contains(g.devices, d) {
				g.devices = append(g.devices, d)
			}
		}
	}
	out := make([]ring, 0, len(groups))
	for _, g := range groups {
		slices.Sort(g.devices)
		out = append(out, *g)
	}
	slices.SortFunc(out, func(x, y ring) int { return cmp.Compare(x.devices[0], y.devices[0]) })
	return out
}

// pairs are the port pairs of links whose two ends nav read: a LAG's
// members, or the link's own ports.
type portPair struct {
	link       Link
	a, b       Interface
	aDev, bDev string
}

func (c *checker) pairs() (out []portPair, lagPairs []portPair) {
	for _, l := range c.s.Links {
		if l.Kind != LinkPhysical && l.Kind != LinkLAG {
			continue
		}
		if l.Confidence != Confirmed && l.Confidence != Reported {
			continue // an FDB guess may cross a hypervisor bridge or an unmanaged switch
		}
		if !c.managed(l.A.Device) || !c.managed(l.B.Device) {
			continue
		}
		ai, aok := c.iface(l.A.Device, l.A.Interface)
		bi, bok := c.iface(l.B.Device, l.B.Interface)
		if aok && bok {
			p := portPair{link: l, a: ai, b: bi, aDev: l.A.Device, bDev: l.B.Device}
			if l.Kind == LinkLAG {
				lagPairs = append(lagPairs, p)
			} else {
				out = append(out, p)
			}
		}
		for _, m := range l.Members {
			ma, aok := c.iface(l.A.Device, m.A)
			mb, bok := c.iface(l.B.Device, m.B)
			if aok && bok {
				out = append(out, portPair{link: l, a: ma, b: mb, aDev: l.A.Device, bDev: l.B.Device})
			}
		}
	}
	return out, lagPairs
}

func (c *checker) pairName(p portPair) string {
	return fmt.Sprintf("%s ↔ %s", end(c.label(p.aDev), p.a.Name), end(c.label(p.bDev), p.b.Name))
}

// linkChecks compares the two ends of every link both of whose ends nav
// read: native VLAN, tagged VLANs, speed, duplex and MTU.
func (c *checker) linkChecks() []Finding {
	ports, lagPorts := c.pairs()
	// VLAN settings live on the LAG interface of a bond, speed and duplex
	// on its members; MTU on both.
	all := append(slices.Clone(ports), lagPorts...)
	var out []Finding
	type spec struct {
		id    string
		pairs []portPair
		known func(a, b Interface) bool
		same  func(a, b Interface) bool
		show  func(Interface) string
		what  string
	}
	vlanPairs := lagPorts
	for _, p := range ports {
		if p.link.Kind == LinkPhysical {
			vlanPairs = append(vlanPairs, p)
		}
	}
	specs := []spec{
		{CheckNativeVLAN, vlanPairs,
			func(a, b Interface) bool {
				return a.PVID > 0 && b.PVID > 0 && a.FrameTypes != "tagged" && b.FrameTypes != "tagged"
			},
			func(a, b Interface) bool { return a.PVID == b.PVID },
			func(i Interface) string { return fmt.Sprintf("PVID %d", i.PVID) }, "native VLAN"},
		{CheckSpeed, ports,
			func(a, b Interface) bool { return a.Speed > 0 && b.Speed > 0 },
			func(a, b Interface) bool { return a.Speed == b.Speed },
			func(i Interface) string { return FormatSpeed(i.Speed) }, "speed"},
		{CheckDuplex, ports,
			func(a, b Interface) bool { return a.Duplex != "" && b.Duplex != "" },
			func(a, b Interface) bool { return strings.EqualFold(a.Duplex, b.Duplex) },
			func(i Interface) string { return i.Duplex + " duplex" }, "duplex"},
		{CheckMTU, all,
			func(a, b Interface) bool { return a.MTU > 0 && b.MTU > 0 },
			func(a, b Interface) bool { return a.MTU == b.MTU },
			func(i Interface) string { return fmt.Sprintf("MTU %d", i.MTU) }, "MTU"},
	}
	for _, sp := range specs {
		compared := 0
		var bad []Finding
		for _, p := range sp.pairs {
			if !sp.known(p.a, p.b) {
				continue
			}
			compared++
			if sp.same(p.a, p.b) {
				continue
			}
			bad = append(bad, Finding{ID: sp.id, Status: statusFail, Device: c.who(p.aDev),
				Message: fmt.Sprintf("%s mismatch: %s has %s, %s has %s", sp.what,
					end(c.label(p.aDev), p.a.Name), sp.show(p.a), end(c.label(p.bDev), p.b.Name), sp.show(p.b)),
				Details: map[string]any{"a": end(c.label(p.aDev), p.a.Name), "b": end(c.label(p.bDev), p.b.Name), "a_value": sp.show(p.a), "b_value": sp.show(p.b)}})
		}
		out = append(out, summarize(sp.id, bad, compared, sp.what)...)
	}
	out = append(out, c.vlanMismatch(vlanPairs)...)
	return out
}

func summarize(id string, bad []Finding, compared int, what string) []Finding {
	if len(bad) > 0 {
		return bad
	}
	if compared == 0 {
		return []Finding{{ID: id, Status: statusSkip, Message: fmt.Sprintf("no link has the %s known on both ends", what)}}
	}
	return []Finding{{ID: id, Status: statusPass, Message: fmt.Sprintf("%s agrees on %d link(s)", what, compared)}}
}

// vlanMismatch reports VLANs tagged on one end of a link and not on the
// other. A device whose VLAN table has no tagged ports at all (RouterOS
// over SNMP knows only PVIDs) is not judged.
func (c *checker) vlanMismatch(pairs []portPair) []Finding {
	tagged := func(dev string, port Interface) (vlans []int, known bool) {
		d := c.devs[dev]
		for _, v := range d.VLANs {
			if len(v.Tagged) > 0 {
				known = true
			}
			if slices.ContainsFunc(v.Tagged, func(p string) bool { return sameInterface(p, port.Name) }) && !slices.Contains(vlans, v.ID) {
				vlans = append(vlans, v.ID)
			}
		}
		slices.Sort(vlans)
		return vlans, known
	}
	compared := 0
	var bad []Finding
	for _, p := range pairs {
		at, aok := tagged(p.aDev, p.a)
		bt, bok := tagged(p.bDev, p.b)
		if !aok || !bok {
			continue
		}
		compared++
		onlyA := missing(at, bt)
		onlyB := missing(bt, at)
		if len(onlyA) == 0 && len(onlyB) == 0 {
			continue
		}
		var parts []string
		if len(onlyA) > 0 {
			parts = append(parts, fmt.Sprintf("VLAN %s tagged on %s only", joinInts(onlyA), end(c.label(p.aDev), p.a.Name)))
		}
		if len(onlyB) > 0 {
			parts = append(parts, fmt.Sprintf("VLAN %s tagged on %s only", joinInts(onlyB), end(c.label(p.bDev), p.b.Name)))
		}
		bad = append(bad, Finding{ID: CheckVLAN, Status: statusFail, Device: c.who(p.aDev),
			Message: c.pairName(p) + ": " + strings.Join(parts, "; "),
			Details: map[string]any{"a": end(c.label(p.aDev), p.a.Name), "b": end(c.label(p.bDev), p.b.Name), "a_tagged": at, "b_tagged": bt}})
	}
	return summarize(CheckVLAN, bad, compared, "tagged VLAN list")
}

func missing(a, b []int) []int {
	var out []int
	for _, v := range a {
		if !slices.Contains(b, v) {
			out = append(out, v)
		}
	}
	return out
}

func joinInts(v []int) string {
	s := make([]string, len(v))
	for i, n := range v {
		s[i] = fmt.Sprint(n)
	}
	return strings.Join(s, ",")
}

// oneSided warns about a managed device that sees a managed neighbour
// which does not see it back.
func (c *checker) oneSided() []Finding {
	compared := 0
	var bad []Finding
	for _, l := range c.s.Links {
		if l.Kind != LinkPhysical && l.Kind != LinkLAG || !c.managed(l.A.Device) || !c.managed(l.B.Device) {
			continue
		}
		if l.Confidence != Confirmed && l.Confidence != Reported {
			continue
		}
		compared++
		if l.Confidence == Confirmed {
			continue
		}
		bad = append(bad, Finding{ID: CheckOneSidedNeighbor, Status: statusWarn, Device: c.who(l.A.Device),
			Message: fmt.Sprintf("%s hears %s, but %s does not list %s as a neighbour (discovery off or filtered on that port?)",
				end(c.label(l.A.Device), l.A.Interface), end(c.label(l.B.Device), l.B.Interface), c.label(l.B.Device), c.label(l.A.Device)),
			Details: map[string]any{"a": end(c.label(l.A.Device), l.A.Interface), "b": end(c.label(l.B.Device), l.B.Interface)}})
	}
	if len(bad) > 0 {
		return bad
	}
	if compared == 0 {
		return []Finding{{ID: CheckOneSidedNeighbor, Status: statusSkip, Device: "", Message: "no discovery link has both ends read"}}
	}
	return []Finding{{ID: CheckOneSidedNeighbor, Status: statusPass, Device: "", Message: fmt.Sprintf("both ends see each other on %d link(s)", compared)}}
}

// lags warns about LAGs with members down, members outside the
// aggregator, members whose LACP partners differ, or members that land on
// different devices.
func (c *checker) lags() []Finding {
	var bad []Finding
	n := 0
	for _, d := range c.s.Devices {
		if !d.Managed {
			continue
		}
		for _, lag := range d.LAGs {
			n++
			var down, out []string
			partners := map[string]bool{}
			for _, m := range lag.Members {
				i, ok := c.iface(d.ID, m.Interface)
				if ok && i.Disabled {
					continue
				}
				switch {
				case !m.LinkUp:
					down = append(down, m.Interface)
				case m.Aggregated != nil && !*m.Aggregated:
					out = append(out, m.Interface)
				}
				if m.LinkUp && !NoPartner(m.PartnerSystem) {
					partners[strings.ToLower(m.PartnerSystem)] = true
				}
			}
			var probs []string
			if len(down) > 0 {
				probs = append(probs, "down: "+strings.Join(down, ", "))
			}
			if len(out) > 0 {
				probs = append(probs, "not aggregated: "+strings.Join(out, ", "))
			}
			if len(partners) > 1 {
				probs = append(probs, fmt.Sprintf("members see %d different LACP partners", len(partners)))
			}
			if len(probs) > 0 {
				bad = append(bad, Finding{ID: CheckLAGIncomplete, Status: statusWarn, Device: c.who(d.ID),
					Message: fmt.Sprintf("%s %s: %s", d.Label(), lag.Name, strings.Join(probs, "; ")),
					Details: map[string]any{"lag": lag.Name, "down": down, "not_aggregated": out}})
			}
		}
	}
	// Members of one LAG that land on different devices: links from the
	// LAG, or from its member ports, to more than one peer.
	type key struct{ dev, lag string }
	peers := map[key][]string{}
	var order []key
	lagOf := func(dev, port string) string {
		d := c.devs[dev]
		if d == nil || port == "" {
			return ""
		}
		for _, i := range d.Interfaces {
			if len(i.Members) > 0 && (sameInterface(i.Name, port) || slices.ContainsFunc(i.Members, func(m string) bool { return sameInterface(m, port) })) {
				return i.Name
			}
		}
		return ""
	}
	note := func(dev, port, peer string) {
		lag := lagOf(dev, port)
		if lag == "" {
			return
		}
		k := key{dev, lag}
		if _, ok := peers[k]; !ok {
			order = append(order, k)
		}
		if !slices.Contains(peers[k], peer) {
			peers[k] = append(peers[k], peer)
		}
	}
	for _, l := range c.s.Links {
		if l.Kind != LinkPhysical && l.Kind != LinkLAG || l.Confidence == Inferred || l.Confidence == Assumed {
			continue
		}
		note(l.A.Device, l.A.Interface, l.B.Device)
		note(l.B.Device, l.B.Interface, l.A.Device)
	}
	for _, k := range order {
		if len(peers[k]) < 2 {
			continue
		}
		var names []string
		for _, p := range peers[k] {
			names = append(names, c.label(p))
		}
		bad = append(bad, Finding{ID: CheckLAGIncomplete, Status: statusWarn, Device: c.who(k.dev),
			Message: fmt.Sprintf("%s %s: members land on different devices (%s)", c.label(k.dev), k.lag, strings.Join(names, ", ")),
			Details: map[string]any{"lag": k.lag, "peers": names}})
	}
	if len(bad) > 0 {
		return bad
	}
	if n == 0 && len(order) == 0 {
		return []Finding{{ID: CheckLAGIncomplete, Status: statusSkip, Device: "", Message: "no LAGs on the map"}}
	}
	return []Finding{{ID: CheckLAGIncomplete, Status: statusPass, Device: "", Message: fmt.Sprintf("%d LAG(s) complete", max(n, len(order)))}}
}

// newDevices warns about devices that prev does not have, matched by ID
// or by any MAC. Unmanaged segments are left out.
func (c *checker) newDevices(prev *Snapshot) []Finding {
	ids, macs := map[string]bool{}, map[string]bool{}
	for _, d := range prev.Devices {
		ids[d.ID] = true
		for _, m := range d.MACs {
			macs[m] = true
		}
	}
	var bad []Finding
	for _, d := range c.s.Devices {
		if d.Role == RoleSegment || ids[d.ID] || slices.ContainsFunc(d.MACs, func(m string) bool { return macs[m] }) {
			continue
		}
		det := map[string]any{"id": d.ID}
		if len(d.Addresses) > 0 {
			det["addresses"] = d.Addresses
		}
		if len(d.MACs) > 0 {
			det["macs"] = d.MACs
		}
		bad = append(bad, Finding{ID: CheckNewDevice, Status: statusWarn, Device: c.who(d.ID),
			Message: fmt.Sprintf("new since %s: %s", prev.FinishedAt.UTC().Format("2006-01-02 15:04Z"), describe(d)), Details: det})
	}
	if len(bad) > 0 {
		return bad
	}
	return []Finding{{ID: CheckNewDevice, Status: statusPass, Device: "", Message: "no new devices since " + prev.FinishedAt.UTC().Format("2006-01-02 15:04Z")}}
}

func describe(d Device) string {
	s := d.Label()
	if len(d.Addresses) > 0 && d.Addresses[0] != s {
		s += " " + d.Addresses[0]
	}
	if len(d.MACs) > 0 && d.MACs[0] != s {
		s += " (" + d.MACs[0] + ")"
	}
	return s
}

// FormatSpeed writes bits per second as 100M, 1G, 2.5G or 10G.
func FormatSpeed(bps int64) string {
	switch {
	case bps <= 0:
		return ""
	case bps%1_000_000_000 == 0:
		return fmt.Sprintf("%dG", bps/1_000_000_000)
	case bps >= 1_000_000_000:
		return fmt.Sprintf("%gG", float64(bps)/1e9)
	case bps%1_000_000 == 0:
		return fmt.Sprintf("%dM", bps/1_000_000)
	}
	return fmt.Sprintf("%d", bps)
}

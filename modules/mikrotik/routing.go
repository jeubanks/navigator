package mikrotik

import (
	"cmp"
	"slices"
	"strings"

	"github.com/jeubanks/navigator/pkg/topology"
)

// parseRouting builds routing tables, BGP and OSPF from v7 menus, or the
// v6 ones (/routing bgp peer) when those are what the device has. It
// returns nil when the device runs neither BGP nor OSPF and has only the
// main table.
func parseRouting(s *snapshot, d *device) *topology.Routing {
	rt := &topology.Routing{Daemon: "routeros"}

	vrfs := map[string][]string{}
	for _, v := range s.data[pVRF] {
		if !v.bool("disabled") {
			vrfs[v["name"]] = v.list("interfaces")
		}
	}
	names := []string{}
	for _, t := range s.data[pRoutingTable] {
		if !t.bool("disabled") && !slices.Contains(names, t["name"]) {
			names = append(names, t["name"])
		}
	}
	count, ecmp := map[string]int{}, map[string]int{}
	for _, r := range d.Routes {
		count[r.Table]++
		if r.ECMP {
			ecmp[r.Table]++
		}
		if !slices.Contains(names, r.Table) {
			names = append(names, r.Table)
		}
	}
	slices.Sort(names)
	for _, n := range names {
		t := topology.RoutingTable{Name: n, Routes: count[n], ECMPRoutes: ecmp[n]}
		if members, ok := vrfs[n]; ok && n != "main" {
			t.VRF, t.Interfaces = n, members
		}
		rt.Tables = append(rt.Tables, t)
	}
	for i := range d.Routes {
		if _, ok := vrfs[d.Routes[i].Table]; ok && d.Routes[i].Table != "main" {
			d.Routes[i].VRF = d.Routes[i].Table
		}
	}

	rt.BGP = parseBGP(s)
	rt.OSPF = parseOSPF(s)
	if len(rt.BGP) == 0 && rt.OSPF == nil && len(rt.Tables) <= 1 {
		return nil
	}
	return rt
}

// hostAddr strips a /32 or /128 and a %interface from an address.
func hostAddr(a string) string {
	a, _, _ = strings.Cut(a, "%")
	for _, suf := range []string{"/32", "/128"} {
		a = strings.TrimSuffix(a, suf)
	}
	return a
}

func parseBGP(s *snapshot) []topology.BGPPeer {
	var out []topology.BGPPeer
	// v7: connections are the configured peers, sessions their state.
	sessions := map[string]record{}
	used := map[string]bool{}
	for _, r := range s.data[pBGPSession] {
		sessions[hostAddr(r["remote.address"])] = r
	}
	for _, c := range s.data[pBGPConn] {
		addr := hostAddr(c["remote.address"])
		p := topology.BGPPeer{
			Name: c["name"], Description: c["comment"], Instance: c["instance"],
			VRF:      firstNonEmpty(c["vrf"], c["routing-table"]),
			LocalAS:  int64(firstInt(c["local.as"], c["as"])),
			RemoteAS: int64(firstInt(c["remote.as"])), RemoteAddress: addr,
			LocalAddress: hostAddr(c["local.address"]), Disabled: c.bool("disabled"), State: "idle",
		}
		if r, ok := sessions[addr]; ok {
			used[addr] = true
			fillSession(&p, r)
		}
		out = append(out, p)
	}
	// Sessions with no connection of their own (listen ranges).
	for addr, r := range sessions {
		if used[addr] {
			continue
		}
		p := topology.BGPPeer{Name: r["name"], RemoteAddress: addr, Instance: r["instance"]}
		fillSession(&p, r)
		out = append(out, p)
	}
	// v6: one menu holds both.
	for _, r := range s.data[pBGPPeer] {
		p := topology.BGPPeer{
			Name: r["name"], Description: r["comment"], Instance: r["instance"],
			RemoteAS: r.int64("remote-as"), RemoteAddress: hostAddr(r["remote-address"]),
			RemoteID: r["remote-id"], LocalAddress: hostAddr(r["local-address"]),
			State: topology.NormalizeBGPState(r["state"]), Disabled: r.bool("disabled"),
			UptimeSeconds: parseUptime(r["uptime"]),
		}
		p.Established = p.State == "established" || r.bool("established")
		if v, ok := r["prefix-count"]; ok && v != "" {
			n := r.int64("prefix-count")
			p.PrefixesReceived = &n
		}
		out = append(out, p)
	}
	slices.SortStableFunc(out, func(a, b topology.BGPPeer) int {
		return cmp.Or(cmp.Compare(a.VRF, b.VRF), cmp.Compare(a.RemoteAddress, b.RemoteAddress))
	})
	return out
}

// fillSession copies v7 session state into p. RouterOS v7 does not count
// advertised prefixes per session, so PrefixesSent stays unknown.
func fillSession(p *topology.BGPPeer, r record) {
	p.Established = r.bool("established") || strings.EqualFold(r["state"], "established")
	switch {
	case p.Established:
		p.State = "established"
	case r["state"] != "":
		p.State = topology.NormalizeBGPState(r["state"])
	default:
		p.State = "idle"
	}
	p.RemoteID = firstNonEmpty(r["remote.id"], p.RemoteID)
	if as := r.int64("remote.as"); as > 0 {
		p.RemoteAS = as
	}
	if as := r.int64("local.as"); as > 0 {
		p.LocalAS = as
	}
	p.LocalAddress = firstNonEmpty(hostAddr(r["local.address"]), p.LocalAddress)
	p.AddressFamily = r["remote.afi"]
	if p.Established {
		p.UptimeSeconds = parseUptime(r["uptime"])
	}
	if _, ok := r["prefix-count"]; ok {
		n := r.int64("prefix-count")
		p.PrefixesReceived = &n
	}
}

func parseOSPF(s *snapshot) *topology.OSPF {
	insts, areas, ifs, nbrs := s.data[pOSPFInst], s.data[pOSPFArea], s.data[pOSPFIface], s.data[pOSPFNbr]
	if len(insts) == 0 && len(nbrs) == 0 {
		return nil
	}
	o := &topology.OSPF{}
	lsas := map[string]int{} // instance|area
	for _, l := range s.data[pOSPFLSA] {
		lsas[l["instance"]+"|"+l["area"]]++
	}
	for _, in := range insts {
		inst := topology.OSPFInstance{
			Name: in["name"], RouterID: in["router-id"], VRF: firstNonEmpty(in["vrf"], in["routing-table"]),
			Version: firstInt(in["version"]), Disabled: in.bool("disabled"),
		}
		for _, a := range areas {
			if a["instance"] != inst.Name && a["instance"] != "" {
				continue
			}
			ar := topology.OSPFArea{ID: a["area-id"], Name: a["name"], Type: a["type"]}
			if _, ok := s.data[pOSPFLSA]; ok {
				n := lsas[inst.Name+"|"+a["name"]] + lsas[inst.Name+"|"+a["area-id"]]
				ar.LSAs = &n
			}
			inst.Areas = append(inst.Areas, ar)
		}
		o.Instances = append(o.Instances, inst)
	}
	for _, r := range ifs {
		if r.bool("disabled") {
			continue
		}
		addr, iface, _ := strings.Cut(r["address"], "%")
		o.Interfaces = append(o.Interfaces, topology.OSPFInterface{
			Instance: r["instance"], Area: r["area"], Interface: firstNonEmpty(r["interface"], iface), Address: addr,
			NetworkType: r["network-type"], State: topology.NormalizeOSPFState(r["state"]),
			Cost: r.int("cost"), Priority: r.int("priority"), Passive: r.bool("passive"),
			DR: hostAddr(firstNonEmpty(r["dr"], r["dr-address"])), BDR: hostAddr(firstNonEmpty(r["bdr"], r["backup-dr-address"])),
		})
	}
	for _, r := range nbrs {
		addr, iface, _ := strings.Cut(r["address"], "%")
		n := topology.OSPFNeighbor{
			Instance: r["instance"], Area: r["area"], Interface: firstNonEmpty(r["interface"], iface), Address: addr,
			RouterID: r["router-id"], State: topology.NormalizeOSPFState(r["state"]), Priority: r.int("priority"),
			StateChanges: r.int("state-changes"), UptimeSeconds: parseUptime(r["adjacency"]),
		}
		dr, bdr := hostAddr(firstNonEmpty(r["dr"], r["dr-address"])), hostAddr(firstNonEmpty(r["bdr"], r["backup-dr-address"]))
		switch {
		case dr == "" && bdr == "":
		case addr == dr:
			n.Role = "dr"
		case addr == bdr:
			n.Role = "bdr"
		default:
			n.Role = "drother"
		}
		o.Neighbors = append(o.Neighbors, n)
	}
	return o
}

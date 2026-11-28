package linux

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/jeubanks/navigator/pkg/topology"
)

// Routing and bond commands. All are read-only. vtysh and birdc usually
// need root or the frrvty/bird group, so they run under sudo with
// vars.sudo; birdc -r is its restricted, read-only mode.
const (
	CmdBonding = `for f in /proc/net/bonding/*; do [ -r "$f" ] && echo "==> $f" && cat "$f"; done; true`
	CmdVRFs    = "ip -j -d link show type vrf"

	CmdFRRBGP          = "vtysh -c 'show bgp vrf all summary json'"
	CmdFRROSPF         = "vtysh -c 'show ip ospf vrf all json'"
	CmdFRROSPFIfaces   = "vtysh -c 'show ip ospf vrf all interface json'"
	CmdFRROSPFNbrs     = "vtysh -c 'show ip ospf vrf all neighbor json'"
	CmdFRRRouteSummary = "vtysh -c 'show ip route vrf all summary json'"

	CmdBirdProtocols = "birdc -r show protocols all"
	CmdBirdOSPFNbrs  = "birdc -r show ospf neighbors"
)

func init() {
	for _, c := range []string{CmdFRRBGP, CmdFRROSPF, CmdFRROSPFIfaces, CmdFRROSPFNbrs, CmdFRRRouteSummary, CmdBirdProtocols, CmdBirdOSPFNbrs} {
		sudoCommands[c] = true
	}
}

// routingCommands are the routing daemon commands for the active units.
func routingCommands(units map[string]bool, wrap func(string) string) []string {
	var cmds []string
	switch {
	case units["frr"]:
		cmds = []string{CmdFRRBGP, CmdFRROSPF, CmdFRROSPFIfaces, CmdFRROSPFNbrs, CmdFRRRouteSummary}
	case units["bird"]:
		cmds = []string{CmdBirdProtocols, CmdBirdOSPFNbrs}
	}
	for i, c := range cmds {
		cmds[i] = wrap(c)
	}
	return cmds
}

// gatherRouting reads VRFs and, when FRR or BIRD runs, BGP and OSPF.
// routes are the main-table routes collected already (ECMP counts).
func gatherRouting(r *runner, e *extended, units map[string]bool, wrap func(string) string, routes []map[string]any) *topology.Routing {
	rt := &topology.Routing{}
	main := topology.RoutingTable{Name: "main"}
	for _, x := range routes {
		main.Routes++
		if _, ok := x["nexthops"]; ok {
			main.ECMPRoutes++
		}
	}
	rt.Tables = append(rt.Tables, main)
	if out, err := r.ok(CmdVRFs); err != nil {
		e.fail("network.routing.vrfs", err)
	} else if vrfs, err := parseVRFs(out); err != nil {
		e.fail("network.routing.vrfs", err)
	} else {
		rt.Tables = append(rt.Tables, vrfs...)
	}

	switch {
	case units["frr"]:
		rt.Daemon = "frr"
		gatherFRR(r, e, wrap, rt)
	case units["bird"]:
		rt.Daemon = "bird"
		gatherBird(r, e, wrap, rt)
	}
	return rt
}

func gatherFRR(r *runner, e *extended, wrap func(string) string, rt *topology.Routing) {
	need := func(cmd, section string) (string, bool) {
		out, err := r.ok(wrap(cmd))
		if err != nil {
			e.unavailable[section] = sudoHint(err.Error()) + frrHint(wrap(cmd))
			return "", false
		}
		return out, true
	}
	if out, ok := need(CmdFRRBGP, "network.routing.bgp"); ok {
		peers, err := parseFRRBGP(out)
		if err != nil {
			e.fail("network.routing.bgp", err)
		}
		rt.BGP = peers
	}
	o := &topology.OSPF{}
	if out, ok := need(CmdFRROSPF, "network.routing.ospf"); ok {
		if err := parseFRROSPF(out, o); err != nil {
			e.fail("network.routing.ospf", err)
		}
	}
	if out, ok := need(CmdFRROSPFIfaces, "network.routing.ospf.interfaces"); ok {
		if err := parseFRROSPFIfaces(out, o); err != nil {
			e.fail("network.routing.ospf.interfaces", err)
		}
	}
	if out, ok := need(CmdFRROSPFNbrs, "network.routing.ospf.neighbors"); ok {
		if err := parseFRROSPFNbrs(out, o); err != nil {
			e.fail("network.routing.ospf.neighbors", err)
		}
	}
	if len(o.Instances) > 0 || len(o.Neighbors) > 0 {
		rt.OSPF = o
	}
	if out, ok := need(CmdFRRRouteSummary, "network.routing.tables"); ok {
		if err := parseFRRRouteSummary(out, rt); err != nil {
			e.fail("network.routing.tables", err)
		}
	}
}

func frrHint(cmd string) string {
	if strings.HasPrefix(cmd, "sudo ") {
		return ""
	}
	return " (vtysh needs root or the frrvty group: set vars.sudo: true)"
}

func gatherBird(r *runner, e *extended, wrap func(string) string, rt *topology.Routing) {
	out, err := r.ok(wrap(CmdBirdProtocols))
	if err != nil {
		e.unavailable["network.routing.bgp"] = sudoHint(err.Error())
		return
	}
	peers, ospfInsts := parseBirdProtocols(out)
	rt.BGP = peers
	if len(ospfInsts) == 0 {
		return
	}
	o := &topology.OSPF{Instances: ospfInsts}
	if out, err := r.ok(wrap(CmdBirdOSPFNbrs)); err != nil {
		e.unavailable["network.routing.ospf.neighbors"] = sudoHint(err.Error())
	} else {
		o.Neighbors = parseBirdOSPFNbrs(out)
	}
	rt.OSPF = o
}

// --- VRFs ---

func parseVRFs(s string) ([]topology.RoutingTable, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var links []ipLink
	if err := json.Unmarshal([]byte(s), &links); err != nil {
		return nil, fmt.Errorf("parse ip link vrf: %w", err)
	}
	var out []topology.RoutingTable
	for _, l := range links {
		// iproute2 prints [{},{}] when there are no VRFs.
		if l.Ifname == "" || l.Linkinfo == nil {
			continue
		}
		t := topology.RoutingTable{VRF: l.Ifname, Name: l.Ifname}
		if id, ok := l.Linkinfo.InfoData["table"].(float64); ok {
			t.Name = strconv.Itoa(int(id))
		}
		out = append(out, t)
	}
	return out, nil
}

// --- FRR ---

// parseFRRBGP reads "show bgp vrf all summary json": VRF name to address
// family to summary with peers.
func parseFRRBGP(s string) ([]topology.BGPPeer, error) {
	var doc map[string]map[string]json.RawMessage
	if err := json.Unmarshal([]byte(s), &doc); err != nil {
		return nil, fmt.Errorf("parse vtysh bgp summary: %w", err)
	}
	type peer struct {
		RemoteAs      json.Number `json:"remoteAs"`
		LocalAs       json.Number `json:"localAs"`
		State         string      `json:"state"`
		PeerState     string      `json:"peerState"`
		UptimeMsec    int64       `json:"peerUptimeMsec"`
		PfxRcd        *int64      `json:"pfxRcd"`
		PfxSnt        *int64      `json:"pfxSnt"`
		Desc          string      `json:"desc"`
		Hostname      string      `json:"hostname"`
		AdminShutdown bool        `json:"adminShutDown"`
	}
	type summary struct {
		RouterID string          `json:"routerId"`
		AS       json.Number     `json:"as"`
		VRFName  string          `json:"vrfName"`
		Peers    map[string]peer `json:"peers"`
	}
	var out []topology.BGPPeer
	seen := map[string]int{}
	vrfs := make([]string, 0, len(doc))
	for v := range doc {
		vrfs = append(vrfs, v)
	}
	sort.Strings(vrfs)
	for _, vrf := range vrfs {
		afs := make([]string, 0, len(doc[vrf]))
		for af := range doc[vrf] {
			afs = append(afs, af)
		}
		sort.Strings(afs)
		for _, af := range afs {
			var sm summary
			if err := json.Unmarshal(doc[vrf][af], &sm); err != nil || sm.Peers == nil {
				continue // vrfId, vrfName and other scalars sit beside the families
			}
			addrs := make([]string, 0, len(sm.Peers))
			for a := range sm.Peers {
				addrs = append(addrs, a)
			}
			sort.Strings(addrs)
			for _, a := range addrs {
				p := sm.Peers[a]
				st := topology.NormalizeBGPState(p.State)
				bp := topology.BGPPeer{
					Name: p.Hostname, Description: p.Desc, VRF: vrf, AddressFamily: af,
					RemoteAddress: a, State: st, Established: st == "established",
					Disabled:         p.AdminShutdown || strings.Contains(strings.ToLower(p.State), "admin"),
					PrefixesReceived: p.PfxRcd, PrefixesSent: p.PfxSnt,
				}
				bp.RemoteAS, _ = p.RemoteAs.Int64()
				if bp.LocalAS, _ = p.LocalAs.Int64(); bp.LocalAS == 0 {
					bp.LocalAS, _ = sm.AS.Int64()
				}
				if bp.Established {
					bp.UptimeSeconds = p.UptimeMsec / 1000
				}
				// One session can show under several address families;
				// keep one peer per VRF and address, adding up prefixes.
				k := vrf + "|" + a
				if i, ok := seen[k]; ok {
					out[i].AddressFamily += "," + af
					out[i].PrefixesReceived = addPtr(out[i].PrefixesReceived, p.PfxRcd)
					out[i].PrefixesSent = addPtr(out[i].PrefixesSent, p.PfxSnt)
					continue
				}
				seen[k] = len(out)
				out = append(out, bp)
			}
		}
	}
	return out, nil
}

func addPtr(a, b *int64) *int64 {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	n := *a + *b
	return &n
}

// frrVRFs splits FRR's "vrf all" JSON, which is keyed by VRF name (with
// scalars such as vrfName and vrfId beside the data in older releases).
func frrVRFs(s string) (map[string]map[string]json.RawMessage, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal([]byte(s), &doc); err != nil {
		return nil, err
	}
	out := map[string]map[string]json.RawMessage{}
	for k, v := range doc {
		var m map[string]json.RawMessage
		if json.Unmarshal(v, &m) == nil {
			out[k] = m
		}
	}
	return out, nil
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func parseFRROSPF(s string, o *topology.OSPF) error {
	vrfs, err := frrVRFs(s)
	if err != nil {
		return fmt.Errorf("parse vtysh ospf: %w", err)
	}
	for _, vrf := range sortedKeys(vrfs) {
		m := vrfs[vrf]
		var rid string
		_ = json.Unmarshal(m["routerId"], &rid)
		if rid == "" && m["areas"] == nil {
			continue
		}
		inst := topology.OSPFInstance{Name: "ospf", Version: 2, RouterID: rid, VRF: vrf}
		var areas map[string]struct {
			LSANumber *int `json:"lsaNumber"`
			Stub      bool `json:"stubArea"`
			NSSA      bool `json:"nssa"`
		}
		_ = json.Unmarshal(m["areas"], &areas)
		for _, id := range sortedKeys(areas) {
			a := areas[id]
			t := "default"
			switch {
			case a.Stub:
				t = "stub"
			case a.NSSA:
				t = "nssa"
			}
			inst.Areas = append(inst.Areas, topology.OSPFArea{ID: id, Type: t, LSAs: a.LSANumber})
		}
		o.Instances = append(o.Instances, inst)
	}
	return nil
}

func parseFRROSPFIfaces(s string, o *topology.OSPF) error {
	vrfs, err := frrVRFs(s)
	if err != nil {
		return fmt.Errorf("parse vtysh ospf interface: %w", err)
	}
	for _, vrf := range sortedKeys(vrfs) {
		var ifs map[string]struct {
			IfUp        bool   `json:"ifUp"`
			OSPFEnabled bool   `json:"ospfEnabled"`
			Address     string `json:"ipAddress"`
			Area        string `json:"area"`
			NetworkType string `json:"networkType"`
			Cost        int    `json:"cost"`
			Priority    int    `json:"priority"`
			State       string `json:"state"`
			DR          string `json:"drAddress"`
			BDR         string `json:"bdrAddress"`
			Passive     bool   `json:"timerPassiveIface"`
		}
		_ = json.Unmarshal(vrfs[vrf]["interfaces"], &ifs)
		for _, name := range sortedKeys(ifs) {
			i := ifs[name]
			if !i.OSPFEnabled {
				continue
			}
			o.Interfaces = append(o.Interfaces, topology.OSPFInterface{
				Instance: vrf, Area: strings.Fields(i.Area + " ")[0], Interface: name, Address: i.Address,
				NetworkType: strings.ToLower(i.NetworkType), State: topology.NormalizeOSPFState(i.State),
				Cost: i.Cost, Priority: i.Priority, Passive: i.Passive, DR: i.DR, BDR: i.BDR,
			})
		}
	}
	return nil
}

func parseFRROSPFNbrs(s string, o *topology.OSPF) error {
	vrfs, err := frrVRFs(s)
	if err != nil {
		return fmt.Errorf("parse vtysh ospf neighbor: %w", err)
	}
	type nbr struct {
		Priority  int    `json:"priority"`
		State     string `json:"state"`
		NbrState  string `json:"nbrState"`
		Role      string `json:"role"`
		UpMsec    int64  `json:"upTimeInMsec"`
		Address   string `json:"ifaceAddress"`
		Interface string `json:"ifaceName"`
		Area      string `json:"areaId"`
	}
	for _, vrf := range sortedKeys(vrfs) {
		var nbrs map[string][]nbr
		_ = json.Unmarshal(vrfs[vrf]["neighbors"], &nbrs)
		for _, rid := range sortedKeys(nbrs) {
			for _, n := range nbrs[rid] {
				state := firstNonEmptyStr(n.NbrState, n.State)
				role := n.Role
				if role == "" {
					if _, r, ok := strings.Cut(state, "/"); ok {
						role = r
					}
				}
				iface, _, _ := strings.Cut(n.Interface, ":") // "eth1:10.0.12.1"
				o.Neighbors = append(o.Neighbors, topology.OSPFNeighbor{
					Instance: vrf, Area: n.Area, Interface: iface, Address: n.Address, RouterID: rid,
					State: topology.NormalizeOSPFState(state), Role: topology.NormalizeOSPFState(role),
					Priority: n.Priority, UptimeSeconds: n.UpMsec / 1000,
				})
			}
		}
	}
	return nil
}

// parseFRRRouteSummary sets route counts per VRF from "show ip route vrf
// all summary json".
func parseFRRRouteSummary(s string, rt *topology.Routing) error {
	var doc map[string]struct {
		RoutesTotal    int `json:"routesTotal"`
		RoutesTotalFib int `json:"routesTotalFib"`
	}
	if err := json.Unmarshal([]byte(s), &doc); err != nil {
		return fmt.Errorf("parse vtysh route summary: %w", err)
	}
	for vrf, sm := range doc {
		name := vrf
		if vrf == "default" {
			name = "main"
		}
		i := slices.IndexFunc(rt.Tables, func(t topology.RoutingTable) bool { return t.VRF == vrf || (t.VRF == "" && t.Name == name) })
		if i < 0 {
			rt.Tables = append(rt.Tables, topology.RoutingTable{Name: name, VRF: vrf})
			i = len(rt.Tables) - 1
		}
		if sm.RoutesTotal > rt.Tables[i].Routes {
			rt.Tables[i].Routes = sm.RoutesTotal
		}
	}
	slices.SortStableFunc(rt.Tables, func(a, b topology.RoutingTable) int {
		if a.Name == "main" {
			return -1
		}
		if b.Name == "main" {
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	return nil
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// --- BIRD ---

// parseBirdProtocols reads "birdc show protocols all": a header line per
// protocol ("name proto table state since info"), then indented details.
func parseBirdProtocols(s string) ([]topology.BGPPeer, []topology.OSPFInstance) {
	var peers []topology.BGPPeer
	var ospf []topology.OSPFInstance
	var cur *topology.BGPPeer
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimRight(l, "\r")
		if l == "" || strings.HasPrefix(l, "BIRD ") || strings.HasPrefix(l, "Name ") {
			continue
		}
		if l[0] != ' ' && l[0] != '\t' {
			cur = nil
			f := strings.Fields(l)
			if len(f) < 4 {
				continue
			}
			switch f[1] {
			case "BGP":
				info := ""
				if len(f) > 5 {
					info = strings.Join(f[5:], " ")
				}
				st := topology.NormalizeBGPState(info)
				if st == "" {
					st = strings.ToLower(f[3])
				}
				peers = append(peers, topology.BGPPeer{Name: f[0], State: st, Established: st == "established", Disabled: f[3] == "down" && info == ""})
				cur = &peers[len(peers)-1]
			case "OSPF":
				ospf = append(ospf, topology.OSPFInstance{Name: f[0], Version: 2, Disabled: f[3] == "down"})
			}
			continue
		}
		if cur == nil {
			continue
		}
		k, v, ok := strings.Cut(strings.TrimSpace(l), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Neighbor address":
			cur.RemoteAddress, _, _ = strings.Cut(v, "%")
		case "Neighbor AS":
			cur.RemoteAS, _ = strconv.ParseInt(v, 10, 64)
		case "Local AS":
			cur.LocalAS, _ = strconv.ParseInt(v, 10, 64)
		case "Neighbor ID":
			cur.RemoteID = v
		case "Source address":
			cur.LocalAddress = v
		case "Description":
			cur.Description = v
		case "BGP state":
			cur.State = topology.NormalizeBGPState(v)
			cur.Established = cur.State == "established"
		case "Routes":
			// "10 imported, 0 filtered, 5 exported, 3 preferred"
			for _, part := range strings.Split(v, ",") {
				f := strings.Fields(part)
				if len(f) != 2 {
					continue
				}
				n, err := strconv.ParseInt(f[0], 10, 64)
				if err != nil {
					continue
				}
				switch f[1] {
				case "imported":
					cur.PrefixesReceived = addPtr(cur.PrefixesReceived, &n)
				case "exported":
					cur.PrefixesSent = addPtr(cur.PrefixesSent, &n)
				}
			}
		}
	}
	return peers, ospf
}

// parseBirdOSPFNbrs reads "birdc show ospf neighbors":
//
//	ospf1:
//	Router ID   	Pri	     State     	DTime	Interface  Router IP
//	10.0.0.2    	  1	Full/DR     	38.123	eth1       10.0.12.2
func parseBirdOSPFNbrs(s string) []topology.OSPFNeighbor {
	var out []topology.OSPFNeighbor
	inst := ""
	for _, l := range lines(s) {
		f := strings.Fields(l)
		switch {
		case len(f) == 1 && strings.HasSuffix(f[0], ":"):
			inst = strings.TrimSuffix(f[0], ":")
		case len(f) >= 6 && f[0] != "Router" && f[0] != "BIRD":
			state := f[2]
			role := ""
			if _, r, ok := strings.Cut(state, "/"); ok {
				role = r
			}
			pri, _ := strconv.Atoi(f[1])
			out = append(out, topology.OSPFNeighbor{
				Instance: inst, RouterID: f[0], Priority: pri, State: topology.NormalizeOSPFState(state),
				Role: topology.NormalizeOSPFState(role), Interface: f[4], Address: f[5],
			})
		}
	}
	return out
}

// --- Bonds ---

// parseProcBonding reads every /proc/net/bonding file, each introduced by
// "==> /proc/net/bonding/<name>".
func parseProcBonding(s string) []topology.LAG {
	var out []topology.LAG
	var cur *topology.LAG
	var member *topology.LAGMember
	section := ""
	activeAgg, activeSlave := "", ""
	memberAgg := map[string]string{}
	finish := func() {
		if cur == nil {
			return
		}
		for i := range cur.Members {
			m := &cur.Members[i]
			switch {
			case cur.LACP() && activeAgg != "":
				a := memberAgg[m.Interface] == activeAgg && m.LinkUp && !topology.NoPartner(m.PartnerSystem)
				m.Aggregated = &a
			case cur.Mode == "active-backup" && activeSlave != "":
				a := m.Interface == activeSlave
				m.Aggregated = &a
			}
		}
		out = append(out, *cur)
	}
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimRight(l, "\r")
		if name, ok := strings.CutPrefix(l, "==> "); ok {
			finish()
			parts := strings.Split(strings.TrimSpace(name), "/")
			out2 := topology.LAG{Name: parts[len(parts)-1], Members: []topology.LAGMember{}}
			cur, member, section = &out2, nil, ""
			activeAgg, activeSlave = "", ""
			memberAgg = map[string]string{}
			continue
		}
		if cur == nil {
			continue
		}
		t := strings.TrimSpace(l)
		if t == "" {
			continue
		}
		switch {
		case strings.HasPrefix(t, "details actor lacp pdu"):
			section = "actor"
			continue
		case strings.HasPrefix(t, "details partner lacp pdu"):
			section = "partner"
			continue
		case t == "Active Aggregator Info:":
			section = "aggregator"
			continue
		}
		k, v, ok := strings.Cut(t, ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if k == "Slave Interface" {
			cur.Members = append(cur.Members, topology.LAGMember{Interface: v})
			member, section = &cur.Members[len(cur.Members)-1], "slave"
			continue
		}
		indented := strings.HasPrefix(l, " ") || strings.HasPrefix(l, "\t")
		if member == nil {
			if section == "aggregator" && indented {
				if k == "Aggregator ID" {
					activeAgg = v
				}
				continue
			}
			switch k {
			case "Bonding Mode":
				cur.Mode = bondMode(v)
			case "Transmit Hash Policy":
				cur.HashPolicy = strings.Fields(v + " ")[0]
			case "LACP rate":
				cur.LACPRate = v
			case "Min links":
				cur.MinLinks, _ = strconv.Atoi(v)
			case "System MAC address":
				cur.ActorSystem = v
			case "Currently Active Slave":
				activeSlave = v
			}
			continue
		}
		switch {
		case section == "actor" && indented && k == "port key":
			member.ActorKey, _ = strconv.Atoi(v)
		case section == "partner" && indented && k == "system mac address":
			member.PartnerSystem = v
		case section == "partner" && indented && k == "oper key":
			member.PartnerKey, _ = strconv.Atoi(v)
		case k == "MII Status":
			member.LinkUp = v == "up"
		case k == "Link Failure Count":
			member.LinkFailures, _ = strconv.Atoi(v)
		case k == "Aggregator ID":
			memberAgg[member.Interface] = v
		}
	}
	finish()
	return out
}

// bondMode maps the kernel's mode descriptions to short names.
func bondMode(s string) string {
	for _, m := range []struct{ match, mode string }{
		{"802.3ad", "802.3ad"},
		{"active-backup", "active-backup"},
		{"round-robin", "balance-rr"},
		{"xor", "balance-xor"},
		{"broadcast", "broadcast"},
		{"transmit load balancing", "balance-tlb"},
		{"adaptive load balancing", "balance-alb"},
	} {
		if strings.Contains(strings.ToLower(s), m.match) {
			return m.mode
		}
	}
	return s
}

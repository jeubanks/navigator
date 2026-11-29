package mikrotik

import (
	"cmp"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/jeubanks/navigator/pkg/timesync"
	"github.com/jeubanks/navigator/pkg/topology"
)

// device is everything the module knows about one RouterOS device, built
// from a snapshot. Facts, checks and map observations all come from it.
type device struct {
	Identity      string `json:"identity"`
	Version       string `json:"version"`
	Channel       string `json:"channel,omitempty"`
	BuildTime     string `json:"build_time,omitempty"`
	UptimeSeconds int64  `json:"uptime_seconds"`
	Board         string `json:"board,omitempty"`
	Model         string `json:"model,omitempty"`
	Serial        string `json:"serial,omitempty"`
	Architecture  string `json:"architecture,omitempty"`
	Role          string `json:"role"`

	CPU      cpuFact      `json:"cpu"`
	Memory   capacity     `json:"memory"`
	Storage  capacity     `json:"storage"`
	Firmware *firmware    `json:"firmware,omitempty"`
	Health   []healthFact `json:"health,omitempty"`

	Interfaces     []ifaceFact         `json:"interfaces,omitempty"`
	Bonds          []topology.LAG      `json:"bonds,omitempty"`
	Bridges        []bridgeFact        `json:"bridges,omitempty"`
	BridgePorts    []portFact          `json:"bridge_ports,omitempty"`
	VLANs          []topology.VLAN     `json:"vlans,omitempty"`
	InterfaceLists map[string][]string `json:"interface_lists,omitempty"`

	Addresses       []topology.Address `json:"addresses,omitempty"`
	Routes          []topology.Route   `json:"routes,omitempty"`
	DefaultGateways []string           `json:"default_gateways,omitempty"`
	Routing         *topology.Routing  `json:"routing,omitempty"`

	Discovery *discoveryFact      `json:"discovery,omitempty"`
	Neighbors []topology.Neighbor `json:"neighbors,omitempty"`
	FDB       []topology.FDBEntry `json:"bridge_hosts,omitempty"`
	ARP       []topology.ARPEntry `json:"arp,omitempty"`

	NTP *timesync.Status `json:"ntp,omitempty"`

	macs []string // every local MAC, for identity
}

type cpuFact struct {
	Model        string `json:"model,omitempty"`
	Count        int    `json:"count"`
	FrequencyMHz int    `json:"frequency_mhz,omitempty"`
	LoadPct      int    `json:"load_pct"`
}

type capacity struct {
	TotalBytes int64 `json:"total_bytes"`
	FreeBytes  int64 `json:"free_bytes"`
}

// FreePct is the free share in percent, or -1 when the total is unknown.
func (c capacity) FreePct() float64 {
	if c.TotalBytes <= 0 {
		return -1
	}
	return 100 * float64(c.FreeBytes) / float64(c.TotalBytes)
}

type firmware struct {
	Type    string `json:"type,omitempty"`
	Factory string `json:"factory,omitempty"`
	Current string `json:"current,omitempty"`
	Upgrade string `json:"upgrade,omitempty"`
}

type healthFact struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Unit  string `json:"unit,omitempty"`
}

type ifaceFact struct {
	Name        string `json:"name"`
	DefaultName string `json:"default_name,omitempty"`
	Type        string `json:"type"`
	MAC         string `json:"mac,omitempty"`
	MTU         int    `json:"mtu,omitempty"`
	L2MTU       int    `json:"l2mtu,omitempty"`
	Running     bool   `json:"running"`
	Disabled    bool   `json:"disabled"`
	Slave       bool   `json:"slave,omitempty"`
	Comment     string `json:"comment,omitempty"`
	LinkDowns   int64  `json:"link_downs"`
	LastLinkUp  string `json:"last_link_up,omitempty"`
	RxBytes     int64  `json:"rx_bytes"`
	TxBytes     int64  `json:"tx_bytes"`
	RxPackets   int64  `json:"rx_packets"`
	TxPackets   int64  `json:"tx_packets"`
	RxErrors    int64  `json:"rx_errors"`
	TxErrors    int64  `json:"tx_errors"`
	RxDrops     int64  `json:"rx_drops"`
	TxDrops     int64  `json:"tx_drops"`
	// From /interface/ethernet and /interface/vlan.
	AutoNegotiation *bool  `json:"auto_negotiation,omitempty"`
	SpeedSetting    string `json:"speed_setting,omitempty"`
	// From "/interface ethernet monitor once" (SSH, v7): the negotiated
	// rate in bits per second and duplex of a running port.
	Speed  int64  `json:"speed,omitempty"`
	Duplex string `json:"duplex,omitempty"`
	Parent string `json:"parent,omitempty"`
	VLANID int    `json:"vlan_id,omitempty"`
}

type bridgeFact struct {
	Name          string `json:"name"`
	MAC           string `json:"mac,omitempty"`
	VLANFiltering bool   `json:"vlan_filtering"`
	Protocol      string `json:"protocol,omitempty"`
	PVID          int    `json:"pvid,omitempty"`
}

type portFact struct {
	Interface  string `json:"interface"`
	Bridge     string `json:"bridge"`
	PVID       int    `json:"pvid,omitempty"`
	FrameTypes string `json:"frame_types,omitempty"`
	Role       string `json:"stp_role,omitempty"`
	Forwarding *bool  `json:"forwarding,omitempty"`
	Status     string `json:"status,omitempty"`
	Edge       string `json:"edge,omitempty"`
	HWOffload  bool   `json:"hw_offload"`
	Disabled   bool   `json:"disabled"`
	Inactive   bool   `json:"inactive"`
}

type discoveryFact struct {
	Protocols     []string `json:"protocols,omitempty"`
	InterfaceList string   `json:"interface_list,omitempty"`
	Mode          string   `json:"mode,omitempty"`
}

// parse builds a device from a snapshot.
func parse(s *snapshot) *device {
	d := &device{}
	d.Identity = s.one(pIdentity)["name"]

	res := s.one(pResource)
	d.Version, d.Channel = splitVersion(res["version"])
	d.BuildTime = res["build-time"]
	d.UptimeSeconds = parseUptime(res["uptime"])
	d.Board = res["board-name"]
	d.Architecture = res["architecture-name"]
	d.CPU = cpuFact{Model: res["cpu"], Count: res.int("cpu-count"), FrequencyMHz: res.int("cpu-frequency"), LoadPct: res.int("cpu-load")}
	d.Memory = capacity{TotalBytes: parseBytes(res["total-memory"]), FreeBytes: parseBytes(res["free-memory"])}
	d.Storage = capacity{TotalBytes: parseBytes(res["total-hdd-space"]), FreeBytes: parseBytes(res["free-hdd-space"])}

	if rb, ok := s.data[pRouterboard]; ok && len(rb) > 0 && rb[0].bool("routerboard") {
		r := rb[0]
		d.Model, d.Serial = r["model"], r["serial-number"]
		d.Firmware = &firmware{Type: r["firmware-type"], Factory: r["factory-firmware"], Current: r["current-firmware"], Upgrade: r["upgrade-firmware"]}
		if d.Board == "" {
			d.Board = r["board-name"]
		}
	}
	d.Health = parseHealth(s.data[pHealth])
	d.NTP = parseNTP(s)

	parseInterfaces(s, d)
	parseBridges(s, d)

	lists := map[string][]string{}
	for _, l := range s.data[pIfList] {
		if l["name"] != "" {
			lists[l["name"]] = nil
		}
	}
	for _, m := range s.data[pIfListMem] {
		if m.bool("disabled") || m["list"] == "" {
			continue
		}
		lists[m["list"]] = append(lists[m["list"]], m["interface"])
	}
	if len(lists) > 0 {
		d.InterfaceLists = lists
	}

	for _, a := range s.data[pAddress] {
		if a.bool("disabled") || a.bool("invalid") {
			continue
		}
		d.Addresses = append(d.Addresses, topology.Address{Address: a["address"], Network: a["network"], Interface: a["interface"], Dynamic: a.bool("dynamic")})
	}
	parseRoutes(s, d)
	d.Routing = parseRouting(s, d)

	if ds, ok := s.data[pDiscovery]; ok && len(ds) > 0 {
		r := ds[0]
		d.Discovery = &discoveryFact{Protocols: r.list("protocol"), InterfaceList: r["discover-interface-list"], Mode: r["mode"]}
	}
	parseNeighbors(s, d)
	parseFDB(s, d)
	for _, a := range s.data[pARP] {
		if a.bool("disabled") || a["address"] == "" {
			continue
		}
		mac := topology.NormalizeMAC(a["mac-address"])
		complete := a.bool("complete") || (mac != "" && a["status"] != "failed" && a["status"] != "incomplete" && !a.bool("invalid"))
		d.ARP = append(d.ARP, topology.ARPEntry{IP: a["address"], MAC: mac, Interface: a["interface"], Dynamic: a.bool("dynamic"), Complete: complete})
	}

	d.Role = string(topology.RoleRouter)
	for _, b := range d.Bridges {
		n := 0
		for _, p := range d.BridgePorts {
			if p.Bridge == b.Name {
				n++
			}
		}
		if n >= 2 {
			d.Role = string(topology.RoleSwitch)
		}
	}
	slices.Sort(d.macs)
	d.macs = slices.Compact(d.macs)
	return d
}

func parseInterfaces(s *snapshot, d *device) {
	eth := map[string]record{}
	for _, e := range s.data[pEthernet] {
		eth[e["name"]] = e
	}
	vlan := map[string]record{}
	for _, v := range s.data[pVLAN] {
		vlan[v["name"]] = v
	}
	stats := map[string]record{}
	for _, r := range s.data[pIfStats] {
		stats[r["name"]] = r
	}
	ethStats := map[string]record{}
	for _, r := range s.data[pEthStats] {
		ethStats[r["name"]] = r
	}
	for _, r := range s.data[pInterface] {
		if st, ok := stats[r["name"]]; ok {
			r = merged(r, st)
		}
		f := ifaceFact{
			Name: r["name"], DefaultName: r["default-name"], Type: r["type"],
			MAC: topology.NormalizeMAC(r["mac-address"]), MTU: firstInt(r["actual-mtu"], r["mtu"]), L2MTU: r.int("l2mtu"),
			Running: r.bool("running"), Disabled: r.bool("disabled"), Slave: r.bool("slave"), Comment: r["comment"],
			LinkDowns: r.int64("link-downs"), LastLinkUp: r["last-link-up-time"],
			RxBytes: r.int64("rx-byte"), TxBytes: r.int64("tx-byte"), RxPackets: r.int64("rx-packet"), TxPackets: r.int64("tx-packet"),
			RxErrors: r.int64("rx-error"), TxErrors: r.int64("tx-error"), RxDrops: r.int64("rx-drop"), TxDrops: r.int64("tx-drop"),
		}
		if es, ok := ethStats[f.Name]; ok {
			f.RxErrors += sumInts(es, ethRxErrors...)
			f.TxErrors += sumInts(es, ethTxErrors...)
		}
		if e, ok := eth[f.Name]; ok {
			if v, ok := e["auto-negotiation"]; ok {
				b := v == "true" || v == "yes"
				f.AutoNegotiation = &b
			}
			f.SpeedSetting = e["speed"]
		}
		if m, ok := s.ethMonitor[f.Name]; ok {
			f.Speed = parseRate(m["rate"])
			switch m["full-duplex"] {
			case "true", "yes":
				f.Duplex = "full"
			case "false", "no":
				f.Duplex = "half"
			}
		}
		if v, ok := vlan[f.Name]; ok {
			f.Parent, f.VLANID = v["interface"], v.int("vlan-id")
		}
		if f.MAC != "" {
			d.macs = append(d.macs, f.MAC)
		}
		d.Interfaces = append(d.Interfaces, f)
	}
	running := map[string]bool{}
	for _, i := range d.Interfaces {
		running[i.Name] = i.Running
	}
	for _, b := range s.data[pBonding] {
		d.Bonds = append(d.Bonds, parseBond(b, s.bondMembers[b["name"]], running))
	}
}

// parseBond builds a LAG from /interface/bonding and, when it was read,
// "monitor-slaves" (v7), which gives each member's LACP state.
func parseBond(b record, mon []record, running map[string]bool) topology.LAG {
	l := topology.LAG{
		Name: b["name"], Mode: b["mode"], HashPolicy: b["transmit-hash-policy"], MinLinks: b.int("min-links"),
	}
	switch b["lacp-rate"] {
	case "30secs":
		l.LACPRate = "slow"
	case "1sec":
		l.LACPRate = "fast"
	default:
		l.LACPRate = b["lacp-rate"]
	}
	if !l.LACP() {
		l.LACPRate = ""
	}
	byIf := map[string]record{}
	for _, m := range mon {
		byIf[firstNonEmpty(m["interface"], m["slave"], m["name"])] = m
	}
	for _, name := range firstList(b, "slaves", "ports") {
		m := topology.LAGMember{Interface: name, LinkUp: running[name]}
		if r, ok := byIf[name]; ok {
			if v, ok := r["active"]; ok {
				a := v == "true" || v == "yes"
				m.Aggregated = &a
			}
			m.PartnerSystem = firstNonEmpty(r["partner-sys-id"], r["partner-system-id"], r["lacp-partner-system-id"])
			m.PartnerKey = firstInt(r["partner-key"], r["partner-oper-key"])
			m.ActorKey = firstInt(r["actor-key"], r["lacp-key"], r["actor-oper-key"])
			if l.ActorSystem == "" {
				l.ActorSystem = firstNonEmpty(r["actor-sys-id"], r["lacp-system-id"], r["actor-system-id"])
			}
		}
		l.Members = append(l.Members, m)
	}
	return l
}

func parseBridges(s *snapshot, d *device) {
	for _, b := range s.data[pBridge] {
		mac := topology.NormalizeMAC(b["mac-address"])
		if mac != "" {
			d.macs = append(d.macs, mac)
		}
		d.Bridges = append(d.Bridges, bridgeFact{Name: b["name"], MAC: mac, VLANFiltering: b.bool("vlan-filtering"), Protocol: b["protocol-mode"], PVID: b.int("pvid")})
	}
	for _, p := range s.data[pBridgePort] {
		d.BridgePorts = append(d.BridgePorts, portFact{
			Interface: p["interface"], Bridge: p["bridge"], PVID: p.int("pvid"), FrameTypes: p["frame-types"],
			Role: p["role"], Forwarding: optBool(p, "forwarding"), Status: p["status"], Edge: firstNonEmpty(p["edge-port"], p["edge"]), HWOffload: p.bool("hw") || p.bool("hw-offload"),
			Disabled: p.bool("disabled"), Inactive: p.bool("inactive"),
		})
	}
	for _, v := range s.data[pBridgeVLAN] {
		if v.bool("disabled") {
			continue
		}
		tagged := firstList(v, "current-tagged", "tagged")
		untagged := firstList(v, "current-untagged", "untagged")
		for _, id := range expandVLANs(v["vlan-ids"]) {
			d.VLANs = append(d.VLANs, topology.VLAN{ID: id, Bridge: v["bridge"], Tagged: tagged, Untagged: untagged})
		}
	}
	slices.SortStableFunc(d.VLANs, func(a, b topology.VLAN) int {
		return cmp.Or(cmp.Compare(a.Bridge, b.Bridge), cmp.Compare(a.ID, b.ID))
	})
}

func parseRoutes(s *snapshot, d *device) {
	for _, r := range append(append([]record{}, s.data[pRoute]...), s.data[pRoute6]...) {
		if r.bool("disabled") {
			continue
		}
		gws := r.list("gateway")
		gw := r["gateway"]
		if len(gws) > 1 {
			gw = gws[0]
		} else {
			gws = nil
		}
		rt := topology.Route{
			Destination: r["dst-address"], Gateway: gw, Gateways: gws, Interface: routeInterface(r),
			Distance: r.int("distance"), Active: r.bool("active"), Connected: r.bool("connect"),
			ECMP: r.bool("ecmp") || len(gws) > 1, Protocol: routeProtocol(r), Table: firstNonEmpty(r["routing-table"], "main"),
		}
		if rt.Connected && rt.Interface == "" {
			rt.Interface = gw
		}
		d.Routes = append(d.Routes, rt)
		if rt.Default() && rt.Active && gw != "" {
			ip := gw
			if i := strings.IndexByte(ip, '%'); i >= 0 {
				ip = ip[:i]
			}
			if _, err := netip.ParseAddr(ip); err == nil && !slices.Contains(d.DefaultGateways, ip) {
				d.DefaultGateways = append(d.DefaultGateways, ip)
			}
		}
	}
}

// routeProtocol names where a route came from, from its flag properties.
func routeProtocol(r record) string {
	for _, p := range []string{"connect", "static", "bgp", "ospf", "rip", "dhcp", "vpn", "modem", "slaac", "copy"} {
		if r.bool(p) {
			return p
		}
	}
	if r.bool("dynamic") {
		return "dynamic"
	}
	return ""
}

// routeInterface finds the outgoing interface: immediate-gw is
// "10.0.10.1%vlan10" on v7, and gateway is the interface name on connected
// routes.
func routeInterface(r record) string {
	if _, iface, ok := strings.Cut(r["immediate-gw"], "%"); ok {
		return iface
	}
	if _, iface, ok := strings.Cut(r["gateway"], "%"); ok {
		return iface
	}
	if r.bool("connect") {
		return r["gateway"]
	}
	return ""
}

func parseNeighbors(s *snapshot, d *device) {
	bridges := map[string]bool{}
	for _, b := range d.Bridges {
		bridges[b.Name] = true
	}
	for _, r := range s.data[pNeighbor] {
		n := topology.Neighbor{
			LocalInterface:  localPort(r.list("interface"), bridges),
			Identity:        r["identity"],
			RemoteInterface: remotePort(r["interface-name"], r["platform"]),
			Address:         firstNonEmpty(r["address4"], ipv4Only(r["address"])),
			Address6:        firstNonEmpty(r["address6"], ipv6Only(r["address"])), // "ipv6" is a yes/no flag, not an address
			MAC:             topology.NormalizeMAC(r["mac-address"]),
			Platform:        r["platform"],
			Version:         r["version"],
			Board:           r["board"],
			SystemDesc:      r["system-description"],
			Capabilities:    firstList(r, "system-caps-enabled", "system-caps"),
			Methods:         r.list("discovered-by"),
		}
		if len(n.Methods) == 0 {
			n.Methods = []string{"neighbor"}
		}
		d.Neighbors = append(d.Neighbors, n)
	}
	d.Neighbors = mergeNeighbors(d.Neighbors, logicalInterfaces(d), d.onLink)
	slices.SortStableFunc(d.Neighbors, func(a, b topology.Neighbor) int {
		return cmp.Or(compareIfName(a.LocalInterface, b.LocalInterface), cmp.Compare(a.Identity, b.Identity))
	})
}

// onLink reports whether ip is inside one of the device's subnets.
func (d *device) onLink(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, x := range d.Addresses {
		if p, err := netip.ParsePrefix(x.Address); err == nil && p.Masked().Contains(a) {
			return true
		}
	}
	return false
}

// logicalInterfaces are interfaces with no port of their own (VLANs,
// bridges), where MNDP and CDP often hear a neighbour that LLDP also hears
// on the physical port.
func logicalInterfaces(d *device) map[string]bool {
	out := map[string]bool{}
	for _, i := range d.Interfaces {
		switch i.Type {
		case "vlan", "bridge":
			out[i.Name] = true
		}
	}
	for _, b := range d.Bridges {
		out[b.Name] = true
	}
	return out
}

// mergeNeighbors folds entries heard on logical interfaces into the entry
// for the same neighbour on a physical port, so one neighbour is one entry
// with every protocol that heard it. Entries with no physical counterpart
// are kept as they are.
func mergeNeighbors(ns []topology.Neighbor, logical map[string]bool, onLink func(string) bool) []topology.Neighbor {
	phys := map[string][]int{} // identity to physical entries
	for i, n := range ns {
		if n.Identity != "" && !logical[n.LocalInterface] {
			phys[n.Identity] = append(phys[n.Identity], i)
		}
	}
	drop := map[int]bool{}
	for i, n := range ns {
		targets := phys[n.Identity]
		if !logical[n.LocalInterface] || len(targets) == 0 {
			continue
		}
		drop[i] = true
		for _, j := range targets {
			p := &ns[j]
			for _, m := range n.Methods {
				if !slices.Contains(p.Methods, m) {
					p.Methods = append(p.Methods, m)
				}
			}
			slices.Sort(p.Methods)
			// Prefer an address on a subnet this device has an address on.
			if p.Address == "" || (!onLink(p.Address) && onLink(n.Address)) {
				p.Address = firstNonEmpty(n.Address, p.Address)
			}
			p.Address6 = firstNonEmpty(p.Address6, n.Address6)
			p.Platform = firstNonEmpty(p.Platform, n.Platform)
			p.Version = firstNonEmpty(p.Version, n.Version)
			p.Board = firstNonEmpty(p.Board, n.Board)
		}
	}
	out := ns[:0:0]
	for i, n := range ns {
		if !drop[i] {
			out = append(out, n)
		}
	}
	return out
}

// remotePort strips the bridge from a MikroTik LLDP port name
// ("BR1/ether1" is port ether1 of bridge BR1). Other vendors keep slashes
// in port names (Gi1/0/1), so only MikroTik names are changed.
func remotePort(name, platform string) string {
	if platform == "MikroTik" {
		if i := strings.LastIndexByte(name, '/'); i >= 0 {
			return name[i+1:]
		}
	}
	return name
}

// localPort picks the physical port from a neighbour's interface list,
// which v7 gives as "ether5,bridge" (the port, then the bridge it is in).
func localPort(ifs []string, bridges map[string]bool) string {
	for _, i := range ifs {
		if !bridges[i] {
			return i
		}
	}
	if len(ifs) > 0 {
		return ifs[0]
	}
	return ""
}

func parseFDB(s *snapshot, d *device) {
	for _, r := range s.data[pBridgeHost] {
		if r.bool("disabled") || r.bool("invalid") {
			continue
		}
		mac := topology.NormalizeMAC(r["mac-address"])
		if mac == "" {
			continue
		}
		e := topology.FDBEntry{MAC: mac, VLAN: r.int("vid"), Interface: r["on-interface"], Bridge: r["bridge"], Local: r.bool("local"), Dynamic: r.bool("dynamic")}
		if e.Local {
			d.macs = append(d.macs, mac)
		}
		d.FDB = append(d.FDB, e)
	}
	slices.SortStableFunc(d.FDB, func(a, b topology.FDBEntry) int {
		return cmp.Or(compareIfName(a.Interface, b.Interface), cmp.Compare(a.VLAN, b.VLAN), cmp.Compare(a.MAC, b.MAC))
	})
}

func parseHealth(rs []record) []healthFact {
	var out []healthFact
	if len(rs) == 0 {
		return nil
	}
	// v7: one record per sensor with name, value and type.
	if _, ok := rs[0]["name"]; ok {
		for _, r := range rs {
			out = append(out, healthFact{Name: r["name"], Value: r["value"], Unit: r["type"]})
		}
		return out
	}
	// v6: one record with a property per sensor, values like "45C".
	keys := make([]string, 0, len(rs[0]))
	for k := range rs[0] {
		if !strings.HasPrefix(k, ".") {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		v := rs[0][k]
		num := strings.TrimRightFunc(v, func(r rune) bool { return !unicode.IsDigit(r) && r != '.' })
		out = append(out, healthFact{Name: k, Value: num, Unit: strings.TrimPrefix(v, num)})
	}
	return out
}

// observations converts a device to the map model.
func (d *device) observations(source string, seen time.Time) *topology.Observations {
	o := &topology.Observations{
		Source: source,
		Seen:   seen,
		Device: topology.DeviceInfo{
			Name: d.Identity, Role: topology.Role(d.Role), Vendor: "MikroTik", Model: firstNonEmpty(d.Model, d.Board),
			Serial: d.Serial, OS: "RouterOS", Version: d.Version, ChassisMAC: d.chassisMAC(), MACs: d.macs,
		},
		Addresses: d.Addresses,
		Neighbors: d.Neighbors,
		FDB:       d.FDB,
		ARP:       d.ARP,
		VLANs:     d.VLANs,
		Routes:    d.Routes,
		LAGs:      d.Bonds,
		Routing:   d.Routing,
	}
	if o.Device.Name == "" {
		o.Device.Name = source
	}
	stp := map[string]string{}
	for _, b := range d.Bridges {
		stp[b.Name] = b.Protocol
	}
	ports := map[string]portFact{}
	for _, p := range d.BridgePorts {
		ports[p.Interface] = p
	}
	bonds := map[string][]string{}
	for _, b := range d.Bonds {
		for _, m := range b.Members {
			bonds[b.Name] = append(bonds[b.Name], m.Interface)
		}
	}
	for _, f := range d.Interfaces {
		i := topology.Interface{
			Name: f.Name, Type: f.Type, MAC: f.MAC, MTU: f.MTU, L2MTU: f.L2MTU, Running: f.Running, Disabled: f.Disabled,
			Members: bonds[f.Name], Parent: f.Parent, VLANID: f.VLANID, Comment: f.Comment,
		}
		if p, ok := ports[f.Name]; ok {
			i.Bridge, i.PVID = p.Bridge, p.PVID
			i.FrameTypes = frameTypes(p.FrameTypes)
			i.STPRole = p.Role
			i.STPState = stpState(p, stp[p.Bridge])
		}
		i.Speed, i.Duplex = f.Speed, f.Duplex
		o.Interfaces = append(o.Interfaces, i)
	}
	return o
}

// parseRate reads a RouterOS link rate such as "10Mbps", "1Gbps" or
// "2.5Gbps" as bits per second.
func parseRate(s string) int64 {
	s = strings.TrimSuffix(strings.TrimSpace(s), "bps")
	mult := 1.0
	switch {
	case strings.HasSuffix(s, "G"):
		mult, s = 1e9, strings.TrimSuffix(s, "G")
	case strings.HasSuffix(s, "M"):
		mult, s = 1e6, strings.TrimSuffix(s, "M")
	case strings.HasSuffix(s, "k"):
		mult, s = 1e3, strings.TrimSuffix(s, "k")
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f <= 0 {
		return 0
	}
	return int64(f * mult)
}

// frameTypes normalises a bridge port's frame-types setting.
func frameTypes(s string) string {
	switch s {
	case "admit-only-vlan-tagged":
		return "tagged"
	case "admit-only-untagged-and-priority-tagged":
		return "untagged"
	case "admit-all":
		return "all"
	}
	return ""
}

// stpState is a bridge port's spanning tree state: "off" when its bridge
// runs no STP, "disabled" for a disabled port, "blocking" for an
// alternate or backup port or one that is not forwarding, else
// "forwarding" when RouterOS says so. Unknown is empty.
func stpState(p portFact, protocol string) string {
	switch {
	case p.Disabled:
		return "disabled"
	case protocol == "none":
		return "off"
	case protocol == "":
		return ""
	}
	switch p.Role {
	case "alternate-port", "backup-port":
		return "blocking"
	case "disabled-port":
		return "disabled"
	}
	if p.Forwarding != nil {
		if *p.Forwarding {
			return "forwarding"
		}
		return "blocking"
	}
	if p.Role == "root-port" || p.Role == "designated-port" {
		return "forwarding"
	}
	return ""
}

func optBool(r record, k string) *bool {
	v, ok := r[k]
	if !ok || v == "" {
		return nil
	}
	b := v == "true" || v == "yes"
	return &b
}

// chassisMAC is the bridge MAC when there is a bridge, else the lowest
// ethernet MAC.
func (d *device) chassisMAC() string {
	for _, b := range d.Bridges {
		if b.MAC != "" {
			return b.MAC
		}
	}
	best := ""
	for _, i := range d.Interfaces {
		if i.Type == "ether" && i.MAC != "" && (best == "" || i.MAC < best) {
			best = i.MAC
		}
	}
	return best
}

// splitVersion splits "7.16.1 (stable)" into version and channel.
func splitVersion(s string) (string, string) {
	v, ch, ok := strings.Cut(strings.TrimSpace(s), " ")
	if !ok {
		return v, ""
	}
	return v, strings.Trim(strings.TrimSpace(ch), "()")
}

// Ethernet error counters from "/interface ethernet print stats". Switch
// chips report errors here rather than in /interface.
var (
	ethRxErrors = []string{"rx-fcs-error", "rx-align-error", "rx-code-error", "rx-fragment", "rx-jabber", "rx-too-short", "rx-length-error", "rx-carrier-error"}
	ethTxErrors = []string{"tx-late-collision", "tx-excessive-collision", "tx-underrun", "tx-fcs-error"}
)

func sumInts(r record, keys ...string) int64 {
	var n int64
	for _, k := range keys {
		n += r.int64(k)
	}
	return n
}

// merged returns a copy of a with b's properties added where a lacks them.
func merged(a, b record) record {
	out := make(record, len(a)+len(b))
	for k, v := range b {
		out[k] = v
	}
	for k, v := range a {
		out[k] = v
	}
	return out
}

// parseUptime reads RouterOS durations: "1w2d3h4m5s" (REST, v7 print),
// "1w2d03:04:05" (v6), and "1970-03-17 11:45:19", which is how :serialize
// writes a duration (as a time since the Unix epoch).
func parseUptime(s string) int64 {
	s = strings.TrimSpace(s)
	if t, err := time.Parse("2006-01-02 15:04:05", s); err == nil {
		return t.Unix()
	}
	var total int64
	if i := strings.IndexByte(s, ':'); i >= 0 {
		// The clock part starts after the last unit letter.
		j := strings.LastIndexAny(s[:i], "wd")
		clock := s[j+1:]
		parts := strings.Split(clock, ":")
		if len(parts) == 3 {
			h, _ := strconv.Atoi(parts[0])
			m, _ := strconv.Atoi(parts[1])
			sec, _ := strconv.ParseFloat(parts[2], 64)
			total += int64(h)*3600 + int64(m)*60 + int64(sec)
		}
		s = s[:j+1]
	}
	units := map[string]int64{"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1, "ms": 0}
	num := ""
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			num += string(c)
			continue
		}
		u := string(c)
		if c == 'm' && i+1 < len(s) && s[i+1] == 's' {
			u = "ms"
			i++
		}
		n, _ := strconv.ParseInt(num, 10, 64)
		total += n * units[u]
		num = ""
	}
	return total
}

// parseBytes reads "1073741824" (REST) or "1024.0MiB" / "16.0KiB" (v6
// print) into bytes.
func parseBytes(s string) int64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	for _, u := range []struct {
		suf  string
		mult float64
	}{{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30}, {"TiB", 1 << 40}, {"B", 1}} {
		if num, ok := strings.CutSuffix(s, u.suf); ok {
			f, _ := strconv.ParseFloat(num, 64)
			return int64(f * u.mult)
		}
	}
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

// expandVLANs reads "10", "10,20" or "100-103" into IDs, capped to valid
// IDs.
func expandVLANs(s string) []int {
	var out []int
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := strconv.Atoi(lo)
		if err != nil {
			continue
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(hi); err != nil {
				continue
			}
		}
		for id := max(a, 1); id <= min(b, 4094); id++ {
			out = append(out, id)
		}
	}
	return out
}

func ipv4Only(s string) string {
	if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
		return s
	}
	return ""
}

func ipv6Only(s string) string {
	if a, err := netip.ParseAddr(s); err == nil && a.Is6() {
		return s
	}
	return ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func firstInt(vals ...string) int {
	for _, v := range vals {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n
		}
	}
	return 0
}

func firstList(r record, keys ...string) []string {
	for _, k := range keys {
		if _, ok := r[k]; ok {
			return r.list(k)
		}
	}
	return nil
}

// compareIfName orders interface names naturally: ether2 before ether10.
func compareIfName(a, b string) int {
	pa, na := splitTrailingNumber(a)
	pb, nb := splitTrailingNumber(b)
	return cmp.Or(cmp.Compare(pa, pb), cmp.Compare(na, nb), cmp.Compare(a, b))
}

func splitTrailingNumber(s string) (string, int) {
	i := len(s)
	for i > 0 && s[i-1] >= '0' && s[i-1] <= '9' {
		i--
	}
	n, _ := strconv.Atoi(s[i:])
	return s[:i], n
}

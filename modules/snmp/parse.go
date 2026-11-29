package snmp

import (
	"cmp"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jeubanks/navigator/pkg/timesync"
	"github.com/jeubanks/navigator/pkg/topology"
	"github.com/jeubanks/navigator/pkg/transport/snmp"
)

// device is everything the module knows about one agent, built from a
// snapshot. Facts, checks and map observations all come from it.
type device struct {
	Name          string `json:"name"`
	Description   string `json:"description,omitempty"`
	ObjectID      string `json:"object_id,omitempty"`
	Vendor        string `json:"vendor,omitempty"`
	Model         string `json:"model,omitempty"`
	Serial        string `json:"serial,omitempty"`
	OS            string `json:"os,omitempty"`
	Version       string `json:"version,omitempty"`
	Contact       string `json:"contact,omitempty"`
	Location      string `json:"location,omitempty"`
	UptimeSeconds int64  `json:"uptime_seconds"`
	Role          string `json:"role"`
	ChassisMAC    string `json:"chassis_mac,omitempty"`

	CPU      *cpuFact     `json:"cpu,omitempty"`
	Memory   *capacity    `json:"memory,omitempty"`
	Storage  *capacity    `json:"storage,omitempty"`
	Firmware *firmware    `json:"firmware,omitempty"`
	Health   []healthFact `json:"health,omitempty"`

	Interfaces  []ifaceFact     `json:"interfaces,omitempty"`
	Bonds       []topology.LAG  `json:"bonds,omitempty"`
	Bridge      string          `json:"bridge,omitempty"`
	BridgePorts []portFact      `json:"bridge_ports,omitempty"`
	VLANs       []topology.VLAN `json:"vlans,omitempty"`

	Addresses       []topology.Address `json:"addresses,omitempty"`
	Routes          []topology.Route   `json:"routes,omitempty"`
	DefaultGateways []string           `json:"default_gateways,omitempty"`
	Routing         *topology.Routing  `json:"routing,omitempty"`

	NTP *timesync.Status `json:"ntp,omitempty"`

	Neighbors []topology.Neighbor `json:"neighbors,omitempty"`
	FDB       []topology.FDBEntry `json:"fdb,omitempty"`
	ARP       []topology.ARPEntry `json:"arp,omitempty"`

	macs    []string       // every local MAC, for identity
	ifNames map[int]string // ifIndex to interface name
	ports   map[int]string // dot1dBasePort to interface name
}

type cpuFact struct {
	Count   int `json:"count"`
	LoadPct int `json:"load_pct"`
}

type capacity struct {
	Name       string `json:"name,omitempty"`
	TotalBytes int64  `json:"total_bytes"`
	FreeBytes  int64  `json:"free_bytes"`
}

// FreePct is the free share in percent, or -1 when the total is unknown.
func (c *capacity) FreePct() float64 {
	if c == nil || c.TotalBytes <= 0 {
		return -1
	}
	return 100 * float64(c.FreeBytes) / float64(c.TotalBytes)
}

type firmware struct {
	Current string `json:"current,omitempty"`
	Upgrade string `json:"upgrade,omitempty"`
}

// healthFact is one sensor. Unit is C, V, A, W, Hz, rpm, %RH, or empty
// for a state; OK is false when the sensor reports a fault.
type healthFact struct {
	Name  string  `json:"name"`
	Value float64 `json:"value"`
	Unit  string  `json:"unit,omitempty"`
	State string  `json:"state,omitempty"`
	OK    bool    `json:"ok"`
}

type ifaceFact struct {
	Index     int    `json:"index"`
	Name      string `json:"name"`
	Descr     string `json:"descr,omitempty"`
	Alias     string `json:"alias,omitempty"`
	Type      string `json:"type"`
	IfType    int    `json:"if_type"`
	MAC       string `json:"mac,omitempty"`
	MTU       int    `json:"mtu,omitempty"`
	Speed     int64  `json:"speed,omitempty"` // bits per second
	Duplex    string `json:"duplex,omitempty"`
	Running   bool   `json:"running"`
	Disabled  bool   `json:"disabled"`
	Parent    string `json:"parent,omitempty"`
	RxBytes   int64  `json:"rx_bytes"`
	TxBytes   int64  `json:"tx_bytes"`
	RxPackets int64  `json:"rx_packets"`
	TxPackets int64  `json:"tx_packets"`
	RxErrors  int64  `json:"rx_errors"`
	TxErrors  int64  `json:"tx_errors"`
	RxDrops   int64  `json:"rx_drops"`
	TxDrops   int64  `json:"tx_drops"`
}

type portFact struct {
	Port      int    `json:"port"`
	Interface string `json:"interface"`
	PVID      int    `json:"pvid,omitempty"`
	STPState  string `json:"stp_state,omitempty"`
}

// parse builds a device from a snapshot.
func parse(s *snapshot) *device {
	d := &device{ifNames: map[int]string{}, ports: map[int]string{}}
	d.Name = s.str(oSysName)
	d.Description = s.str(oSysDescr)
	d.ObjectID = s.str(oSysObjectID)
	d.Contact, d.Location = s.str(oSysContact), s.str(oSysLocation)
	d.UptimeSeconds = s.num(oSysUpTime) / 100
	ent := enterprise(d.ObjectID)
	d.Vendor = vendors[ent]

	parseEntity(s, d)
	parseVendor(s, d, ent)
	d.NTP = parseNTP(s)
	parseInterfaces(s, d)
	parseBridge(s, d)
	parseLAGs(s, d)
	parseAddresses(s, d)
	parseARP(s, d)
	parseRoutes(s, d)
	d.Routing = parseRouting(s, d)
	parseNeighbors(s, d)
	parseResources(s, d)

	if m := mac(s.scalars[oBridgeAddress]); m != "" {
		d.ChassisMAC = m
		d.macs = append(d.macs, m)
	}
	if d.ChassisMAC == "" {
		if p, ok := s.scalar(oLldpLocChassisSubtype); ok && p.Number() == 4 {
			d.ChassisMAC = mac(s.scalars[oLldpLocChassisID])
		}
	}
	if d.Name == "" {
		d.Name = s.str(oLldpLocSysName)
	}
	d.Role = role(s, d)
	slices.Sort(d.macs)
	d.macs = slices.Compact(d.macs)
	return d
}

// parseEntity reads the chassis entry of ENTITY-MIB.
func parseEntity(s *snapshot, d *device) {
	for _, r := range s.column(cEntClass) {
		if r.Number() != 3 { // chassis
			continue
		}
		get := func(col string) string { return strings.TrimSpace(s.byIndex(col)[r.index].String()) }
		d.Model = firstNonEmpty(get(cEntModelName), d.Model)
		d.Serial = firstNonEmpty(get(cEntSerial), d.Serial)
		d.Version = firstNonEmpty(get(cEntSwRev), d.Version)
		if d.Vendor == "" {
			d.Vendor = get(cEntMfgName)
		}
		break
	}
}

var versionRe = regexp.MustCompile(`(?i)\bversion:?\s+([0-9][^\s,;]*)`)

// parseVendor fills what sysDescr and vendor MIBs say about the platform.
func parseVendor(s *snapshot, d *device, ent int) {
	desc := d.Description
	switch {
	case ent == entMikroTik || strings.HasPrefix(desc, "RouterOS"):
		d.OS = "RouterOS"
		d.Version = firstNonEmpty(s.str(oMtxrVersion), routerOSVersion(desc), d.Version)
		d.Serial = firstNonEmpty(s.str(oMtxrSerial), d.Serial)
		d.Model = firstNonEmpty(s.str(oMtxrBoardName), d.Model, routerOSModel(desc))
		if cur, up := s.str(oMtxrFirmware), s.str(oMtxrFirmwareUpgrade); cur != "" {
			d.Firmware = &firmware{Current: cur, Upgrade: up}
		}
	case strings.Contains(desc, "NX-OS"):
		d.OS = "NX-OS"
	case strings.Contains(desc, "IOS-XE") || strings.Contains(desc, "IOS XE") || strings.Contains(desc, "IOSXE"):
		d.OS = "IOS XE"
	case strings.Contains(desc, "IOS XR"):
		d.OS = "IOS XR"
	case strings.Contains(desc, "Cisco IOS"):
		d.OS = "IOS"
	case strings.Contains(desc, "JUNOS"):
		d.OS = "Junos"
	case strings.Contains(desc, "Arista Networks EOS"):
		d.OS = "EOS"
	case strings.HasPrefix(desc, "Linux"):
		d.OS = "Linux"
	}
	if d.Version == "" {
		if m := versionRe.FindStringSubmatch(desc); m != nil {
			d.Version = m[1]
		}
	}
}

// routerOSVersion reads "RouterOS CRS328-24P-4S+ 7.24.2 (stable)".
func routerOSVersion(desc string) string {
	f := strings.Fields(desc)
	for i := len(f) - 1; i > 0; i-- {
		if f[i] != "" && f[i][0] >= '0' && f[i][0] <= '9' {
			return f[i]
		}
	}
	return ""
}

func routerOSModel(desc string) string {
	f := strings.Fields(desc)
	if len(f) >= 2 && f[0] == "RouterOS" {
		return f[1]
	}
	return ""
}

// ifType values (IANAifType) to the interface types the map uses.
var ifTypes = map[int]string{
	1: "other", 6: "ether", 23: "ppp", 24: "loopback", 53: "virtual", 62: "ether",
	71: "wlan", 117: "ether", 131: "tunnel", 135: "vlan", 136: "vlan", 161: "bond", 209: "bridge",
}

func parseInterfaces(s *snapshot, d *device) {
	get := func(col string) map[string]snmp.PDU { return s.byIndex(col) }
	descr, typ, mtu, speed, phys := get(cIfDescr), get(cIfType), get(cIfMtu), get(cIfSpeed), get(cIfPhysAddress)
	admin, oper := get(cIfAdminStatus), get(cIfOperStatus)
	inU, inDisc, inErr, outU, outDisc, outErr := get(cIfInUcast), get(cIfInDiscards), get(cIfInErrors), get(cIfOutUcast), get(cIfOutDiscards), get(cIfOutErrors)
	name, alias, high := get(cIfName), get(cIfAlias), get(cIfHighSpeed)
	hcIn, hcOut := get(cIfHCInOctets), get(cIfHCOutOctets)
	hcInPk := []map[string]snmp.PDU{get(cIfHCInUcast), get(cIfHCInMcast), get(cIfHCInBcast)}
	hcOutPk := []map[string]snmp.PDU{get(cIfHCOutUcast), get(cIfHCOutMcast), get(cIfHCOutBcast)}
	duplex := get(cDot3Duplex)

	idx := s.column(cIfDescr)
	if len(idx) == 0 {
		idx = s.column(cIfName)
	}
	for _, r := range idx {
		n, err := strconv.Atoi(r.index)
		if err != nil {
			continue
		}
		k := r.index
		f := ifaceFact{
			Index: n, Name: strings.TrimSpace(name[k].String()), Descr: strings.TrimSpace(descr[k].String()),
			Alias: strings.TrimSpace(alias[k].String()), IfType: int(typ[k].Number()),
			MTU: int(mtu[k].Number()), MAC: mac(phys[k]),
			Running: oper[k].Number() == 1, Disabled: admin[k].Number() == 2,
			RxErrors: inErr[k].Number(), TxErrors: outErr[k].Number(), RxDrops: inDisc[k].Number(), TxDrops: outDisc[k].Number(),
		}
		if f.Name == "" {
			f.Name = f.Descr
		}
		if f.Name == "" {
			f.Name = "if" + k
		}
		f.Type = cmp.Or(ifTypes[f.IfType], "other")
		if hs := high[k].Number(); hs > 0 {
			f.Speed = hs * 1_000_000
		} else if sp := speed[k].Number(); sp > 0 && sp < math.MaxUint32 {
			f.Speed = sp
		}
		switch duplex[k].Number() {
		case 2:
			f.Duplex = "half"
		case 3:
			f.Duplex = "full"
		}
		if p, ok := hcIn[k]; ok && !p.Missing() {
			f.RxBytes, f.TxBytes = p.Number(), hcOut[k].Number()
			for i := range hcInPk {
				f.RxPackets += hcInPk[i][k].Number()
				f.TxPackets += hcOutPk[i][k].Number()
			}
		}
		if f.RxPackets == 0 && f.TxPackets == 0 {
			f.RxPackets, f.TxPackets = inU[k].Number(), outU[k].Number()
		}
		if f.MAC != "" {
			d.macs = append(d.macs, f.MAC)
		}
		d.ifNames[n] = f.Name
		d.Interfaces = append(d.Interfaces, f)
	}
	// ifStackTable: a VLAN interface's parent.
	for _, r := range s.column(cIfStackStatus) {
		a := arcs(r.index)
		if len(a) != 2 || a[0] == 0 || a[1] == 0 || r.Number() != 1 {
			continue
		}
		if i := d.iface(a[0]); i != nil && i.Type == "vlan" {
			i.Parent = d.ifNames[a[1]]
		}
	}
}

// iface returns the interface with ifIndex n.
func (d *device) iface(n int) *ifaceFact {
	for i := range d.Interfaces {
		if d.Interfaces[i].Index == n {
			return &d.Interfaces[i]
		}
	}
	return nil
}

func (d *device) ifName(n int64) string {
	if n <= 0 {
		return ""
	}
	return d.ifNames[int(n)]
}

var stpStates = map[int64]string{1: "disabled", 2: "blocking", 3: "listening", 4: "learning", 5: "forwarding", 6: "broken"}

// parseBridge reads BRIDGE-MIB and Q-BRIDGE-MIB: bridge ports, PVIDs,
// VLAN membership and the forwarding database.
func parseBridge(s *snapshot, d *device) {
	var bridges []string
	for _, i := range d.Interfaces {
		if i.Type == "bridge" {
			bridges = append(bridges, i.Name)
		}
	}
	if len(bridges) == 1 {
		d.Bridge = bridges[0]
	}
	pvid, stp := s.byIndex(cQPvid), s.byIndex(cStpPortState)
	for _, r := range s.column(cBasePortIfIndex) {
		port, err := strconv.Atoi(r.index)
		if err != nil {
			continue
		}
		name := d.ifName(r.Number())
		if name == "" {
			continue
		}
		d.ports[port] = name
		d.BridgePorts = append(d.BridgePorts, portFact{Port: port, Interface: name, PVID: int(pvid[r.index].Number()), STPState: stpStates[stp[r.index].Number()]})
	}

	// VLANs: the current table says what is in effect; the static table
	// has names, and stands in when the current one is missing.
	names := map[int]string{}
	for _, r := range s.column(cQVlanStaticName) {
		if v, err := strconv.Atoi(r.index); err == nil {
			names[v] = strings.TrimSpace(r.String())
		}
	}
	fdbVLAN := map[int]int{} // FDB ID to VLAN
	vlans := map[int]*topology.VLAN{}
	addVLAN := func(vid int, egress, untagged []byte) {
		if vid <= 0 || vid > 4094 {
			return
		}
		v := &topology.VLAN{ID: vid, Name: names[vid], Bridge: d.Bridge}
		un := map[int]bool{}
		for _, p := range portList(untagged) {
			un[p] = true
			if n := d.ports[p]; n != "" {
				v.Untagged = append(v.Untagged, n)
			}
		}
		for _, p := range portList(egress) {
			if n := d.ports[p]; n != "" && !un[p] {
				v.Tagged = append(v.Tagged, n)
			}
		}
		vlans[vid] = v
	}
	if s.has(cQVlanCurrentEgress) {
		un := s.byIndex(cQVlanCurrentUntagged)
		fid := s.byIndex(cQVlanFdbID)
		for _, r := range s.column(cQVlanCurrentEgress) {
			a := arcs(r.index) // timeMark.vlan
			if len(a) != 2 {
				continue
			}
			addVLAN(a[1], r.Bytes, un[r.index].Bytes)
			if f, ok := fid[r.index]; ok {
				fdbVLAN[int(f.Number())] = a[1]
			}
		}
	} else {
		un := s.byIndex(cQVlanStaticUntagged)
		for _, r := range s.column(cQVlanStaticEgress) {
			if v, err := strconv.Atoi(r.index); err == nil {
				addVLAN(v, r.Bytes, un[r.index].Bytes)
			}
		}
	}
	if len(vlans) == 0 {
		// No VLAN tables (RouterOS has only dot1qPvid): a port's PVID
		// makes it an untagged member of that VLAN. Tagged membership is
		// unknown.
		for _, p := range d.BridgePorts {
			if p.PVID <= 0 || p.PVID > 4094 {
				continue
			}
			v, ok := vlans[p.PVID]
			if !ok {
				v = &topology.VLAN{ID: p.PVID, Bridge: d.Bridge}
				vlans[p.PVID] = v
			}
			v.Untagged = append(v.Untagged, p.Interface)
		}
	}
	for vid, name := range names {
		if _, ok := vlans[vid]; !ok && vid > 0 && vid <= 4094 {
			vlans[vid] = &topology.VLAN{ID: vid, Name: name, Bridge: d.Bridge}
		}
	}
	for _, v := range vlans {
		d.VLANs = append(d.VLANs, *v)
	}
	slices.SortFunc(d.VLANs, func(a, b topology.VLAN) int { return cmp.Compare(a.ID, b.ID) })

	// FDB: Q-BRIDGE (per VLAN) when the agent has it, else BRIDGE-MIB.
	addFDB := func(m string, vlan int, port, status int64) {
		e := topology.FDBEntry{MAC: m, VLAN: vlan, Interface: d.ports[int(port)], Bridge: d.Bridge}
		switch status {
		case 2: // invalid
			return
		case 3:
			e.Dynamic = true
		case 4:
			e.Local = true
		}
		if port == 0 {
			e.Interface, e.Local = d.Bridge, e.Local || status == 4
		}
		if e.Local {
			d.macs = append(d.macs, m)
		}
		d.FDB = append(d.FDB, e)
	}
	if s.has(cQFdbPort) {
		st := s.byIndex(cQFdbStatus)
		for _, r := range s.column(cQFdbPort) {
			a := arcs(r.index) // fdbId.mac
			if len(a) != 7 {
				continue
			}
			m := macFromArcs(a[1:])
			vlan, ok := fdbVLAN[a[0]]
			if !ok {
				vlan = a[0] // shared or independent learning: the FDB ID is the VLAN
			}
			addFDB(m, vlan, r.Number(), st[r.index].Number())
		}
	} else {
		st := s.byIndex(cTpFdbStatus)
		for _, r := range s.column(cTpFdbPort) {
			if a := arcs(r.index); len(a) == 6 {
				addFDB(macFromArcs(a), 0, r.Number(), st[r.index].Number())
			}
		}
	}
	slices.SortStableFunc(d.FDB, func(a, b topology.FDBEntry) int {
		return cmp.Or(compareIfName(a.Interface, b.Interface), cmp.Compare(a.VLAN, b.VLAN), cmp.Compare(a.MAC, b.MAC))
	})
}

// portList decodes a Q-BRIDGE PortList: the high bit of the first octet is
// port 1.
func portList(b []byte) []int {
	var out []int
	for i, c := range b {
		for bit := 0; bit < 8; bit++ {
			if c&(0x80>>bit) != 0 {
				out = append(out, i*8+bit+1)
			}
		}
	}
	return out
}

// LACP actor and partner state bits (IEEE 802.3ad, MSB first).
const (
	lacpTimeout       = 1
	lacpSync          = 3
	lacpCollecting    = 4
	lacpDistributing  = 5
	lacpStateOctetLen = 1
)

func bit(b []byte, n int) bool {
	return len(b) > n/8 && b[n/8]&(0x80>>(n%8)) != 0
}

// parseLAGs reads IEEE8023-LAG-MIB, or ifStackTable for bonds whose
// members the LAG MIB does not list.
func parseLAGs(s *snapshot, d *device) {
	lags := map[string]*topology.LAG{}
	var order []string
	get := func(name string) *topology.LAG {
		if l, ok := lags[name]; ok {
			return l
		}
		l := &topology.LAG{Name: name}
		lags[name] = l
		order = append(order, name)
		return l
	}
	sel := s.byIndex(cLagPortSelectedAggID)
	actorSys, actorKey := s.byIndex(cLagPortActorSystemID), s.byIndex(cLagPortActorOperKey)
	partnerSys, partnerKey := s.byIndex(cLagPortPartnerSystemID), s.byIndex(cLagPortPartnerOperKey)
	state := s.byIndex(cLagPortActorOperState)
	for _, r := range s.column(cLagPortAttachedAggID) {
		agg := r.Number()
		if agg == 0 {
			agg = sel[r.index].Number()
		}
		port, _ := strconv.Atoi(r.index)
		name := d.ifName(agg)
		if name == "" || port == 0 {
			continue
		}
		l := get(name)
		l.Mode = "802.3ad"
		st := state[r.index].Bytes
		if bit(st, lacpTimeout) {
			l.LACPRate = "fast"
		} else if len(st) >= lacpStateOctetLen {
			l.LACPRate = "slow"
		}
		l.ActorSystem = firstNonEmpty(l.ActorSystem, mac(actorSys[r.index]))
		m := topology.LAGMember{
			Interface:     d.ifName(int64(port)),
			PartnerSystem: mac(partnerSys[r.index]),
			PartnerKey:    int(partnerKey[r.index].Number()),
			ActorKey:      int(actorKey[r.index].Number()),
		}
		if i := d.iface(port); i != nil {
			m.LinkUp = i.Running
		}
		if len(st) > 0 {
			agg := r.Number() != 0 && bit(st, lacpSync) && bit(st, lacpCollecting) && bit(st, lacpDistributing)
			m.Aggregated = &agg
		}
		l.Members = append(l.Members, m)
	}
	for _, r := range s.column(cIfStackStatus) {
		a := arcs(r.index)
		if len(a) != 2 || a[0] == 0 || a[1] == 0 || r.Number() != 1 {
			continue
		}
		hi, lo := d.iface(a[0]), d.iface(a[1])
		if hi == nil || lo == nil || hi.Type != "bond" {
			continue
		}
		l := get(hi.Name)
		if !slices.ContainsFunc(l.Members, func(m topology.LAGMember) bool { return m.Interface == lo.Name }) {
			l.Members = append(l.Members, topology.LAGMember{Interface: lo.Name, LinkUp: lo.Running})
		}
	}
	for _, n := range order {
		l := lags[n]
		slices.SortFunc(l.Members, func(a, b topology.LAGMember) int { return compareIfName(a.Interface, b.Interface) })
		d.Bonds = append(d.Bonds, *l)
	}
}

func parseAddresses(s *snapshot, d *device) {
	masks := s.byIndex(cIPAdEntNetMask)
	for _, r := range s.column(cIPAdEntIfIndex) {
		ip, err := netip.ParseAddr(r.index)
		if err != nil {
			continue
		}
		bits := maskBits(masks[r.index].Text)
		p := netip.PrefixFrom(ip, bits)
		d.Addresses = append(d.Addresses, topology.Address{Address: p.String(), Network: p.Masked().String(), Interface: d.ifName(r.Number())})
	}
	haveV4 := len(d.Addresses) > 0
	typ, prefix, origin := s.byIndex(cIPAddressType), s.byIndex(cIPAddressPrefix), s.byIndex(cIPAddressOrigin)
	for _, r := range s.column(cIPAddressIfIndex) {
		ip, rest, ok := inetAddress(arcs(r.index))
		if !ok || len(rest) != 0 || (ip.Is4() && haveV4) || typ[r.index].Number() == 3 { // broadcast
			continue
		}
		bits := ip.BitLen()
		if pa := arcs(strings.TrimPrefix(prefix[r.index].Text, ".")); len(pa) > 0 {
			if b := pa[len(pa)-1]; b > 0 && b <= ip.BitLen() {
				bits = b
			}
		}
		p := netip.PrefixFrom(ip, bits)
		o := origin[r.index].Number()
		d.Addresses = append(d.Addresses, topology.Address{
			Address: p.String(), Network: p.Masked().String(), Interface: d.ifName(r.Number()),
			Dynamic: o == 4 || o == 5 || o == 6, // dhcp, linklayer, random
		})
	}
}

func parseARP(s *snapshot, d *device) {
	if s.has(cIPNetToPhysPhys) {
		typ, state := s.byIndex(cIPNetToPhysType), s.byIndex(cIPNetToPhysState)
		for _, r := range s.column(cIPNetToPhysPhys) {
			a := arcs(r.index) // ifIndex.type.len.address
			if len(a) < 2 {
				continue
			}
			ip, rest, ok := inetAddress(a[1:])
			if !ok || len(rest) != 0 {
				continue
			}
			t, st := typ[r.index].Number(), state[r.index].Number()
			if t == 2 { // invalid
				continue
			}
			m := mac(r.PDU)
			d.ARP = append(d.ARP, topology.ARPEntry{
				IP: ip.String(), MAC: m, Interface: d.ifName(int64(a[0])),
				Dynamic: t == 3, Complete: m != "" && st != 5 && st != 7,
			})
		}
	} else {
		typ := s.byIndex(cIPNetToMediaType)
		for _, r := range s.column(cIPNetToMediaPhys) {
			a := arcs(r.index) // ifIndex.a.b.c.d
			if len(a) != 5 {
				continue
			}
			t := typ[r.index].Number()
			if t == 2 {
				continue
			}
			m := mac(r.PDU)
			ip := netip.AddrFrom4([4]byte{byte(a[1]), byte(a[2]), byte(a[3]), byte(a[4])}) //nolint:gosec // arcs of an IPv4 index
			d.ARP = append(d.ARP, topology.ARPEntry{IP: ip.String(), MAC: m, Interface: d.ifName(int64(a[0])), Dynamic: t == 3, Complete: m != ""})
		}
	}
	slices.SortStableFunc(d.ARP, func(a, b topology.ARPEntry) int { return compareAddr(a.IP, b.IP) })
}

// routeProtocols are IANAipRouteProtocol values, in the names the map
// uses.
var routeProtocols = map[int64]string{
	1: "other", 2: "connect", 3: "static", 4: "icmp", 8: "rip", 9: "isis", 13: "ospf",
	14: "bgp", 16: "eigrp", 11: "igrp",
}

func parseRoutes(s *snapshot, d *device) {
	type key struct{ dest string }
	byDest := map[key]*topology.Route{}
	var order []key
	add := func(dest netip.Prefix, nh netip.Addr, ifIndex, typ, proto int64) {
		if typ == 2 || typ == 5 { // reject, blackhole
			proto = 0
		}
		r := topology.Route{Destination: dest.Masked().String(), Interface: d.ifName(ifIndex), Active: true}
		r.Protocol = routeProtocols[proto]
		if typ == 3 { // local: directly connected
			r.Connected, r.Protocol = true, "connect"
		}
		if typ == 2 || typ == 5 {
			r.Protocol = "blackhole"
		}
		if nh.IsValid() && !nh.IsUnspecified() {
			r.Gateway = nh.String()
		}
		k := key{r.Destination}
		if prev, ok := byDest[k]; ok && r.Gateway != "" && prev.Gateway != r.Gateway {
			if len(prev.Gateways) == 0 {
				prev.Gateways = []string{prev.Gateway}
			}
			prev.Gateways = append(prev.Gateways, r.Gateway)
			prev.ECMP = true
			return
		}
		byDest[k] = &r
		order = append(order, k)
	}
	if s.has(cInetCidrRouteIfIndex) {
		typ, proto := s.byIndex(cInetCidrRouteType), s.byIndex(cInetCidrRouteProto)
		for _, r := range s.column(cInetCidrRouteIfIndex) {
			dest, nh, ok := inetCidrIndex(arcs(r.index))
			if ok {
				add(dest, nh, r.Number(), typ[r.index].Number(), proto[r.index].Number())
			}
		}
	} else {
		typ, proto := s.byIndex(cIPCidrRouteType), s.byIndex(cIPCidrRouteProto)
		for _, r := range s.column(cIPCidrRouteIfIndex) {
			a := arcs(r.index) // dest(4).mask(4).tos.nexthop(4)
			if len(a) != 13 {
				continue
			}
			dest := netip.PrefixFrom(ipv4(a[0:4]), maskBits(fmt.Sprintf("%d.%d.%d.%d", a[4], a[5], a[6], a[7])))
			add(dest, ipv4(a[9:13]), r.Number(), typ[r.index].Number(), proto[r.index].Number())
		}
	}
	for _, k := range order {
		r := *byDest[k]
		d.Routes = append(d.Routes, r)
		if r.Default() {
			if len(r.Gateways) > 0 {
				d.DefaultGateways = append(d.DefaultGateways, r.Gateways...)
			} else if r.Gateway != "" {
				d.DefaultGateways = append(d.DefaultGateways, r.Gateway)
			}
		}
	}
}

// inetCidrIndex decodes an inetCidrRouteTable index:
// destType.destLen.dest.pfxLen.policyLen.policy.nhType.nhLen.nh.
func inetCidrIndex(a []int) (netip.Prefix, netip.Addr, bool) {
	dest, rest, ok := inetAddress(a)
	if !ok || len(rest) < 2 {
		return netip.Prefix{}, netip.Addr{}, false
	}
	bits := rest[0]
	pl := rest[1]
	rest = rest[2:]
	if pl > len(rest) {
		return netip.Prefix{}, netip.Addr{}, false
	}
	rest = rest[pl:]
	nh, rest, ok := inetAddress(rest)
	if !ok || len(rest) != 0 || bits > dest.BitLen() {
		return netip.Prefix{}, netip.Addr{}, false
	}
	return netip.PrefixFrom(dest, bits), nh, true
}

// inetAddress decodes an InetAddressType.InetAddress pair from an index
// (the address with its length first) and returns the arcs after it. An
// unknown type (0) with length 0 is the unspecified address.
func inetAddress(a []int) (netip.Addr, []int, bool) {
	if len(a) < 2 {
		return netip.Addr{}, nil, false
	}
	typ, n := a[0], a[1]
	if len(a) < 2+n {
		return netip.Addr{}, nil, false
	}
	b := make([]byte, n)
	for i := range n {
		if a[2+i] < 0 || a[2+i] > 255 {
			return netip.Addr{}, nil, false
		}
		b[i] = byte(a[2+i])
	}
	rest := a[2+n:]
	switch {
	case typ == 0 && n == 0:
		return netip.Addr{}, rest, true
	case (typ == 1 || typ == 3) && n >= 4: // ipv4, ipv4z
		return netip.AddrFrom4([4]byte(b[:4])), rest, true
	case (typ == 2 || typ == 4) && n >= 16: // ipv6, ipv6z
		return netip.AddrFrom16([16]byte(b[:16])), rest, true
	}
	return netip.Addr{}, nil, false
}

func ipv4(a []int) netip.Addr {
	var b [4]byte
	for i := range 4 {
		b[i] = byte(a[i]) //nolint:gosec // arcs of an IPv4 index
	}
	return netip.AddrFrom4(b)
}

func maskBits(mask string) int {
	m, err := netip.ParseAddr(mask)
	if err != nil || !m.Is4() {
		return 32
	}
	b := m.As4()
	n := 0
	for _, x := range b {
		for x&0x80 != 0 {
			n++
			x <<= 1
		}
	}
	return n
}

// LLDP capability bits, MSB first (LLDP-MIB LldpSystemCapabilitiesMap).
var lldpCaps = []string{"other", "repeater", "bridge", "wlan-ap", "router", "telephone", "docsis", "station"}

// CDP capability bits (CISCO-CDP-MIB cdpCacheCapabilities, low byte).
var cdpCaps = []struct {
	bit  byte
	name string
}{{0x01, "router"}, {0x02, "bridge"}, {0x04, "bridge"}, {0x08, "switch"}, {0x10, "host"}, {0x40, "repeater"}}

func parseNeighbors(s *snapshot, d *device) {
	local := lldpLocalPorts(s, d)
	get := s.byIndex
	chSub, chID, ptSub, ptID, ptDesc := get(cLldpRemChassisSub), get(cLldpRemChassisID), get(cLldpRemPortIDSubtype), get(cLldpRemPortID), get(cLldpRemPortDesc)
	sysName, sysDesc, capSup, capEn := get(cLldpRemSysName), get(cLldpRemSysDesc), get(cLldpRemCapSupported), get(cLldpRemCapEnabled)

	// Management addresses, keyed by timeMark.localPort.remIndex.
	addrs := map[string][]netip.Addr{}
	for _, r := range s.column(cLldpRemManAddrIf) {
		a := arcs(r.index)
		if len(a) < 5 {
			continue
		}
		k := fmt.Sprintf("%d.%d.%d", a[0], a[1], a[2])
		// The address is an OCTET STRING index: subtype.len.bytes, where
		// subtype is an IANA address family (1 IPv4, 2 IPv6).
		fam, n := a[3], a[4]
		if len(a) < 5+n {
			continue
		}
		b := make([]byte, n)
		for i := range n {
			b[i] = byte(a[5+i]) //nolint:gosec // address octets
		}
		switch {
		case fam == 1 && n == 4:
			addrs[k] = append(addrs[k], netip.AddrFrom4([4]byte(b)))
		case fam == 2 && n == 16:
			addrs[k] = append(addrs[k], netip.AddrFrom16([16]byte(b)))
		}
	}

	for _, r := range s.column(cLldpRemChassisID) {
		a := arcs(r.index)
		if len(a) != 3 {
			continue
		}
		k := r.index
		n := topology.Neighbor{
			LocalInterface: local[a[1]],
			Identity:       strings.TrimSpace(sysName[k].String()),
			SystemDesc:     strings.TrimSpace(sysDesc[k].String()),
			Methods:        []string{"lldp"},
		}
		switch chSub[k].Number() {
		case 4: // macAddress
			n.MAC = mac(chID[k])
		case 5: // networkAddress
			if ip, ok := networkAddress(chID[k].Bytes); ok {
				setAddr(&n, ip)
			}
		}
		switch ptSub[k].Number() {
		case 1, 5, 7: // interfaceAlias, interfaceName, local
			n.RemoteInterface = firstNonEmpty(strings.TrimSpace(ptID[k].String()), strings.TrimSpace(ptDesc[k].String()))
		case 3: // macAddress
			if n.MAC == "" {
				n.MAC = mac(ptID[k])
			}
			n.RemoteInterface = firstNonEmpty(strings.TrimSpace(ptDesc[k].String()), mac(ptID[k]))
		default:
			n.RemoteInterface = firstNonEmpty(strings.TrimSpace(ptDesc[k].String()), printable(ptID[k].Bytes))
		}
		caps := capEn[k].Bytes
		if len(caps) == 0 || allZero(caps) {
			caps = capSup[k].Bytes
		}
		for i, c := range lldpCaps {
			if bit(caps, i) {
				n.Capabilities = append(n.Capabilities, c)
			}
		}
		for _, ip := range addrs[fmt.Sprintf("%d.%d.%d", a[0], a[1], a[2])] {
			setAddr(&n, ip)
		}
		if m := versionRe.FindStringSubmatch(n.SystemDesc); m != nil {
			n.Version = m[1]
		}
		if strings.HasPrefix(n.SystemDesc, "MikroTik RouterOS") {
			// "MikroTik RouterOS 7.25 2026-10-22 14:12:00 RB4011iGS+"
			n.Platform = "MikroTik"
			f := strings.Fields(n.SystemDesc)
			if len(f) >= 3 {
				n.Version = f[2]
			}
			if len(f) >= 4 {
				n.Board = f[len(f)-1]
			}
		}
		d.Neighbors = append(d.Neighbors, n)
	}

	// CDP.
	cdpAddrType, cdpAddr, cdpVer, cdpPort, cdpPlat, cdpCap := get(cCdpAddressType), get(cCdpAddress), get(cCdpVersion), get(cCdpDevicePort), get(cCdpPlatform), get(cCdpCapabilities)
	for _, r := range s.column(cCdpDeviceID) {
		a := arcs(r.index)
		if len(a) != 2 {
			continue
		}
		k := r.index
		n := topology.Neighbor{
			LocalInterface:  d.ifName(int64(a[0])),
			Identity:        strings.TrimSpace(r.String()),
			RemoteInterface: strings.TrimSpace(cdpPort[k].String()),
			Platform:        strings.TrimSpace(cdpPlat[k].String()),
			Methods:         []string{"cdp"},
		}
		if v := strings.TrimSpace(cdpVer[k].String()); v != "" {
			n.SystemDesc = v
			if m := versionRe.FindStringSubmatch(v); m != nil {
				n.Version = m[1]
			}
		}
		if cdpAddrType[k].Number() == 1 && len(cdpAddr[k].Bytes) == 4 {
			setAddr(&n, netip.AddrFrom4([4]byte(cdpAddr[k].Bytes)))
		}
		if c := cdpCap[k].Bytes; len(c) > 0 {
			low := c[len(c)-1]
			for _, x := range cdpCaps {
				if low&x.bit != 0 && !slices.Contains(n.Capabilities, x.name) {
					n.Capabilities = append(n.Capabilities, x.name)
				}
			}
		}
		d.Neighbors = mergeNeighbor(d.Neighbors, n)
	}
	slices.SortStableFunc(d.Neighbors, func(a, b topology.Neighbor) int {
		return cmp.Or(compareIfName(a.LocalInterface, b.LocalInterface), cmp.Compare(a.Identity, b.Identity))
	})
}

// mergeNeighbor adds n, or folds it into an entry for the same neighbour
// on the same port heard by another protocol.
func mergeNeighbor(ns []topology.Neighbor, n topology.Neighbor) []topology.Neighbor {
	for i := range ns {
		p := &ns[i]
		if p.LocalInterface != n.LocalInterface || normIdentity(p.Identity) != normIdentity(n.Identity) {
			continue
		}
		for _, m := range n.Methods {
			if !slices.Contains(p.Methods, m) {
				p.Methods = append(p.Methods, m)
			}
		}
		slices.Sort(p.Methods)
		p.Address = firstNonEmpty(p.Address, n.Address)
		p.Address6 = firstNonEmpty(p.Address6, n.Address6)
		p.RemoteInterface = firstNonEmpty(p.RemoteInterface, n.RemoteInterface)
		p.Platform = firstNonEmpty(p.Platform, n.Platform)
		p.Version = firstNonEmpty(p.Version, n.Version)
		for _, c := range n.Capabilities {
			if !slices.Contains(p.Capabilities, c) {
				p.Capabilities = append(p.Capabilities, c)
			}
		}
		return ns
	}
	return append(ns, n)
}

func normIdentity(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.IndexByte(s, '.'); i > 0 {
		s = s[:i]
	}
	return s
}

func setAddr(n *topology.Neighbor, ip netip.Addr) {
	switch {
	case ip.Is4() && n.Address == "":
		n.Address = ip.String()
	case ip.Is6() && !ip.Is4In6() && n.Address6 == "":
		n.Address6 = ip.String()
	}
}

// networkAddress decodes an LLDP network address: an IANA family octet
// and the address.
func networkAddress(b []byte) (netip.Addr, bool) {
	switch {
	case len(b) == 5 && b[0] == 1:
		return netip.AddrFrom4([4]byte(b[1:])), true
	case len(b) == 17 && b[0] == 2:
		return netip.AddrFrom16([16]byte(b[1:])), true
	}
	return netip.Addr{}, false
}

// lldpLocalPorts maps lldpLocPortNum to interface names. The port number
// is the bridge port on most agents and the ifIndex on others, so the
// port ID and description are matched against interface names first.
func lldpLocalPorts(s *snapshot, d *device) map[int]string {
	byName := map[string]string{}
	for _, i := range d.Interfaces {
		for _, n := range []string{i.Name, i.Descr, i.Alias} {
			if n != "" {
				if _, ok := byName[strings.ToLower(n)]; !ok {
					byName[strings.ToLower(n)] = i.Name
				}
			}
		}
	}
	byMAC := map[string]string{}
	for _, i := range d.Interfaces {
		if i.MAC != "" && i.Type == "ether" {
			if _, dup := byMAC[i.MAC]; dup {
				byMAC[i.MAC] = "" // shared MAC: not a unique key
			} else {
				byMAC[i.MAC] = i.Name
			}
		}
	}
	sub, desc := s.byIndex(cLldpLocPortIDSubtype), s.byIndex(cLldpLocPortDesc)
	out := map[int]string{}
	for _, r := range s.column(cLldpLocPortID) {
		n, err := strconv.Atoi(r.index)
		if err != nil {
			continue
		}
		var name string
		switch sub[r.index].Number() {
		case 1, 5, 7:
			name = byName[strings.ToLower(strings.TrimSpace(r.String()))]
		case 3:
			name = byMAC[mac(r.PDU)]
		}
		if name == "" {
			name = byName[strings.ToLower(strings.TrimSpace(desc[r.index].String()))]
		}
		if name == "" {
			name = firstNonEmpty(d.ports[n], d.ifNames[n])
		}
		if name == "" {
			name = firstNonEmpty(strings.TrimSpace(desc[r.index].String()), printable(r.Bytes))
		}
		out[n] = name
	}
	return out
}

var bgpStates = map[int64]string{1: "idle", 2: "connect", 3: "active", 4: "opensent", 5: "openconfirm", 6: "established"}

var ospfIfStates = map[int64]string{1: "down", 2: "loopback", 3: "waiting", 4: "ptp", 5: "dr", 6: "bdr", 7: "drother"}

var ospfNbrStates = map[int64]string{1: "down", 2: "attempt", 3: "init", 4: "2-way", 5: "exstart", 6: "exchange", 7: "loading", 8: "full"}

var ospfNetTypes = map[int64]string{1: "broadcast", 2: "nbma", 3: "ptp", 5: "ptmp"}

func parseRouting(s *snapshot, d *device) *topology.Routing {
	rt := &topology.Routing{}
	localAS := s.num(oBgpLocalAs)
	st, admin, local, ras, ident, est := s.byIndex(cBgpPeerState), s.byIndex(cBgpPeerAdminStatus), s.byIndex(cBgpPeerLocalAddr), s.byIndex(cBgpPeerRemoteAs), s.byIndex(cBgpPeerIdentifier), s.byIndex(cBgpPeerEstTime)
	for _, r := range s.column(cBgpPeerState) {
		k := r.index
		p := topology.BGPPeer{
			RemoteAddress: k, LocalAS: localAS, RemoteAS: ras[k].Number(),
			LocalAddress: noZero(local[k].Text), RemoteID: noZero(ident[k].Text),
			State: bgpStates[st[k].Number()], Disabled: admin[k].Number() == 1,
		}
		p.Established = p.State == "established"
		if p.Established {
			p.UptimeSeconds = est[k].Number()
		}
		rt.BGP = append(rt.BGP, p)
	}
	slices.SortFunc(rt.BGP, func(a, b topology.BGPPeer) int { return compareAddr(a.RemoteAddress, b.RemoteAddress) })

	if o := parseOSPF(s, d); o != nil {
		rt.OSPF = o
	}
	if len(rt.BGP) == 0 && rt.OSPF == nil {
		return nil
	}
	return rt
}

func parseOSPF(s *snapshot, d *device) *topology.OSPF {
	enabled := s.num(oOspfAdminStat) == 1
	if !enabled && !s.has(cOspfIfAreaID) && !s.has(cOspfNbrState) {
		return nil
	}
	o := &topology.OSPF{}
	inst := topology.OSPFInstance{Version: 2, RouterID: noZero(s.str(oOspfRouterID)), Disabled: !enabled}
	imp, lsas := s.byIndex(cOspfAreaImport), s.byIndex(cOspfAreaLsaCount)
	for _, r := range s.column(cOspfAreaID) {
		a := topology.OSPFArea{ID: r.Text}
		switch imp[r.index].Number() {
		case 1:
			a.Type = "default"
		case 2:
			a.Type = "stub"
		case 3:
			a.Type = "nssa"
		}
		if l, ok := lsas[r.index]; ok && !l.Missing() {
			n := int(l.Number())
			a.LSAs = &n
		}
		inst.Areas = append(inst.Areas, a)
	}
	o.Instances = []topology.OSPFInstance{inst}

	ifByAddr := map[string]string{}
	for _, a := range d.Addresses {
		if p, err := netip.ParsePrefix(a.Address); err == nil {
			ifByAddr[p.Addr().String()] = a.Interface
		}
	}
	typ, adminSt, prio, state, dr, bdr := s.byIndex(cOspfIfType), s.byIndex(cOspfIfAdminStat), s.byIndex(cOspfIfPriority), s.byIndex(cOspfIfState), s.byIndex(cOspfIfDR), s.byIndex(cOspfIfBDR)
	metric := s.byIndex(cOspfIfMetric)
	for _, r := range s.column(cOspfIfAreaID) {
		a := arcs(r.index) // ip(4).addressLessIf
		if len(a) != 5 || adminSt[r.index].Number() == 2 {
			continue
		}
		ip := ipv4(a[:4]).String()
		name := ifByAddr[ip]
		if a[4] != 0 {
			name = d.ifName(int64(a[4]))
		}
		oi := topology.OSPFInterface{
			Area: r.Text, Interface: firstNonEmpty(name, ip), Address: noZero(ip),
			NetworkType: ospfNetTypes[typ[r.index].Number()], State: ospfIfStates[state[r.index].Number()],
			Priority: int(prio[r.index].Number()), DR: noZero(dr[r.index].Text), BDR: noZero(bdr[r.index].Text),
			Cost: int(metric[r.index+".0"].Number()),
		}
		o.Interfaces = append(o.Interfaces, oi)
	}
	rid, nprio, nst, ev := s.byIndex(cOspfNbrRtrID), s.byIndex(cOspfNbrPriority), s.byIndex(cOspfNbrState), s.byIndex(cOspfNbrEvents)
	for _, r := range s.column(cOspfNbrState) {
		a := arcs(r.index)
		if len(a) != 5 {
			continue
		}
		ip := ipv4(a[:4])
		n := topology.OSPFNeighbor{
			Address: ip.String(), RouterID: noZero(rid[r.index].Text), State: ospfNbrStates[nst[r.index].Number()],
			Priority: int(nprio[r.index].Number()), StateChanges: int(ev[r.index].Number()),
		}
		if a[4] != 0 {
			n.Interface = d.ifName(int64(a[4]))
		} else {
			n.Interface = d.interfaceFor(ip)
		}
		for _, oi := range o.Interfaces {
			if oi.Interface == n.Interface {
				n.Area = oi.Area
				switch {
				case oi.DR == n.Address:
					n.Role = "dr"
				case oi.BDR == n.Address:
					n.Role = "bdr"
				case oi.DR != "":
					n.Role = "drother"
				}
			}
		}
		o.Neighbors = append(o.Neighbors, n)
	}
	return o
}

// interfaceFor returns the interface whose subnet holds ip.
func (d *device) interfaceFor(ip netip.Addr) string {
	for _, a := range d.Addresses {
		if p, err := netip.ParsePrefix(a.Address); err == nil && p.Masked().Contains(ip) {
			return a.Interface
		}
	}
	return ""
}

// Sensor units: ENTITY-SENSOR-MIB EntitySensorDataType, and the
// MIKROTIK-MIB gauge units with their scale.
var sensorUnits = map[int64]string{3: "V", 4: "V", 5: "A", 6: "W", 7: "Hz", 8: "C", 9: "%RH", 10: "rpm", 11: "cmm"}

var mtxrUnits = map[int64]struct {
	unit string
	div  float64
}{1: {"C", 1}, 2: {"rpm", 1}, 3: {"V", 10}, 4: {"A", 10}, 5: {"W", 10}, 6: {"", 1}}

func parseResources(s *snapshot, d *device) {
	if loads := s.column(cHrProcessorLoad); len(loads) > 0 {
		var sum int64
		for _, r := range loads {
			sum += r.Number()
		}
		d.CPU = &cpuFact{Count: len(loads), LoadPct: int(sum / int64(len(loads)))}
	}
	typ, descr, units, size, used := s.byIndex(cHrStorageType), s.byIndex(cHrStorageDescr), s.byIndex(cHrStorageUnits), s.byIndex(cHrStorageSize), s.byIndex(cHrStorageUsed)
	for _, r := range s.column(cHrStorageType) {
		k := r.index
		u := units[k].Number()
		c := &capacity{Name: strings.TrimSpace(descr[k].String()), TotalBytes: size[k].Number() * u}
		c.FreeBytes = c.TotalBytes - used[k].Number()*u
		if c.TotalBytes <= 0 {
			continue
		}
		switch typ[k].Text {
		case hrStorageRAM:
			if d.Memory == nil {
				d.Memory = c
			}
		case hrStorageFixedDisk, hrStorageFlash:
			if d.Storage == nil {
				d.Storage = c
			}
		}
	}

	// ENTITY-SENSOR-MIB.
	names, descrs := s.byIndex(cEntName), s.byIndex(cEntDescr)
	scale, prec, val, status := s.byIndex(cSensorScale), s.byIndex(cSensorPrecision), s.byIndex(cSensorValue), s.byIndex(cSensorStatus)
	for _, r := range s.column(cSensorType) {
		k := r.index
		v := float64(val[k].Number())
		if sc := scale[k].Number(); sc >= 1 && sc <= 17 {
			v *= math.Pow(10, float64((sc-9)*3))
		}
		if p := prec[k].Number(); p > 0 && p <= 9 {
			v /= math.Pow(10, float64(p))
		}
		h := healthFact{
			Name:  firstNonEmpty(strings.TrimSpace(names[k].String()), strings.TrimSpace(descrs[k].String()), "sensor "+k),
			Value: round2(v), Unit: sensorUnits[r.Number()], OK: status[k].Number() == 1,
		}
		switch status[k].Number() {
		case 1:
			h.State = "ok"
		case 2:
			h.State, h.OK = "unavailable", true
		case 3:
			h.State = "nonoperational"
		}
		if r.Number() == 12 { // truthvalue
			h.Unit = ""
		}
		d.Health = append(d.Health, h)
	}

	// MIKROTIK-MIB gauges.
	gv, gu := s.byIndex(cMtxrGaugeValue), s.byIndex(cMtxrGaugeUnit)
	for _, r := range s.column(cMtxrGaugeName) {
		k := r.index
		u, ok := mtxrUnits[gu[k].Number()]
		if !ok {
			u.div = 1
		}
		h := healthFact{Name: strings.TrimSpace(r.String()), Value: round2(float64(gv[k].Number()) / u.div), Unit: u.unit, OK: true}
		if gu[k].Number() == 6 { // status: 0 is ok
			h.OK = gv[k].Number() == 0
			h.State = map[bool]string{true: "ok", false: "fail"}[h.OK]
		}
		d.Health = append(d.Health, h)
	}
}

// role is switch when the device bridges between at least two ports,
// router when it forwards IP, else whatever sysServices says.
func role(s *snapshot, d *device) string {
	switch {
	case len(d.BridgePorts) >= 2:
		return string(topology.RoleSwitch)
	case s.num(oIPForwarding) == 1:
		return string(topology.RoleRouter)
	}
	sv := s.num(oSysServices)
	switch {
	case sv&0x02 != 0:
		return string(topology.RoleSwitch)
	case sv&0x04 != 0:
		return string(topology.RoleRouter)
	case sv&0x48 != 0:
		return string(topology.RoleHost)
	}
	return string(topology.RoleUnknown)
}

// observations converts a device to the map model.
func (d *device) observations(source string, seen time.Time) *topology.Observations {
	o := &topology.Observations{
		Source: source,
		Seen:   seen,
		Device: topology.DeviceInfo{
			Name: d.Name, Role: topology.Role(d.Role), Vendor: d.Vendor, Model: d.Model, Serial: d.Serial,
			OS: d.OS, Version: d.Version, ChassisMAC: d.ChassisMAC, MACs: d.macs,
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
	ports := map[string]portFact{}
	for _, p := range d.BridgePorts {
		ports[p.Interface] = p
	}
	members := map[string][]string{}
	for _, b := range d.Bonds {
		for _, m := range b.Members {
			members[b.Name] = append(members[b.Name], m.Interface)
		}
	}
	for _, f := range d.Interfaces {
		i := topology.Interface{
			Name: f.Name, Type: f.Type, MAC: f.MAC, MTU: f.MTU, Speed: f.Speed, Duplex: f.Duplex,
			Running: f.Running, Disabled: f.Disabled, Members: members[f.Name], Parent: f.Parent, Comment: f.Alias,
		}
		if p, ok := ports[f.Name]; ok {
			i.Bridge, i.PVID = d.Bridge, p.PVID
			i.STPState = stpState(p.STPState)
		}
		o.Interfaces = append(o.Interfaces, i)
	}
	return o
}

// stpState maps a BRIDGE-MIB dot1dStpPortState to the map's words.
func stpState(s string) string {
	switch s {
	case "forwarding":
		return "forwarding"
	case "blocking", "listening", "learning", "broken":
		return "blocking"
	case "disabled":
		return "disabled"
	}
	return ""
}

// mac reads a MAC from an octet string: six raw octets, or text such as
// "C4:AD:34:F6:8D:9C" (RouterOS sends LLDP chassis IDs as text).
func mac(p snmp.PDU) string {
	b := p.Bytes
	if len(b) == 6 {
		return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
	}
	return topology.NormalizeMAC(strings.TrimSpace(string(b)))
}

func macFromArcs(a []int) string {
	b := make([]byte, 6)
	for i := range 6 {
		b[i] = byte(a[i]) //nolint:gosec // MAC octets
	}
	return mac(snmp.PDU{Bytes: b})
}

// printable returns b as text when it is printable ASCII, else hex.
func printable(b []byte) string {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return fmt.Sprintf("%x", b)
		}
	}
	return string(b)
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// noZero drops the unspecified IPv4 address that MIBs use for "none".
func noZero(ip string) string {
	if ip == "0.0.0.0" {
		return ""
	}
	return ip
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func round2(f float64) float64 { return math.Round(f*100) / 100 }

func compareAddr(a, b string) int {
	x, err1 := netip.ParseAddr(a)
	y, err2 := netip.ParseAddr(b)
	if err1 != nil || err2 != nil {
		return cmp.Compare(a, b)
	}
	return x.Compare(y)
}

// compareIfName orders names with trailing numbers numerically, so ether2
// sorts before ether10.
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

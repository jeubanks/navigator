package snmp

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/topology"
	snmpc "github.com/jeubanks/navigator/pkg/transport/snmp"
)

func TestInfoSupports(t *testing.T) {
	info := New().Info()
	for _, c := range []struct {
		platform, transport string
		want                bool
	}{
		{"snmp", "snmp", true},
		{"routeros", "snmp", true},
		{"ios", "snmp", true},
		{"routeros", "ssh", false},
		{"snmp", "ssh", false},
	} {
		tg := inventory.Target{Kind: inventory.KindSwitch, Platform: c.platform, Transport: c.transport}
		if got := info.Supports(tg); got != c.want {
			t.Errorf("Supports(%s over %s) = %v, want %v", c.platform, c.transport, got, c.want)
		}
	}
}

func TestCollectCRS328(t *testing.T) {
	m, st := fixtureModule(t, crs328)
	f, err := m.Collect(context.Background(), fixtureEnv(nil))
	if err != nil {
		t.Fatal(err)
	}
	d := f.Data
	for k, want := range map[string]any{
		"name": "Switch1", "vendor": "MikroTik", "model": "CRS328-24P-4S+", "os": "RouterOS",
		"version": "7.24.2", "role": "switch", "bridge": "BR1", "via": "snmp v2c",
	} {
		if d[k] != want {
			t.Errorf("%s = %v, want %v", k, d[k], want)
		}
	}
	if u, ok := d["unavailable"]; ok {
		t.Errorf("unavailable = %v", u)
	}
	// One GET for the system group and one for the MikroTik scalars; no
	// walk outside the tables the module knows.
	if len(st.Walks) == 0 || len(st.Walks) > 120 {
		t.Errorf("%d walks", len(st.Walks))
	}
	for _, w := range st.Walks {
		if strings.HasPrefix(w, ".1.3.6.1.4.1.9.") && !strings.HasPrefix(w, cCdpDeviceID) {
			t.Errorf("walked CDP column %s although the first CDP column was empty", w)
		}
	}
}

func TestObservationsCRS328(t *testing.T) {
	m, _ := fixtureModule(t, crs328)
	o, err := m.Map(context.Background(), fixtureEnv(nil))
	if err != nil {
		t.Fatal(err)
	}
	if o.Device.Name != "Switch1" || o.Device.Role != topology.RoleSwitch || o.Device.ChassisMAC == "" || o.Device.Serial != "SCRUBBED0001" {
		t.Errorf("device = %+v", o.Device)
	}
	if len(o.Interfaces) != 32 {
		t.Fatalf("%d interfaces", len(o.Interfaces))
	}
	ifs := map[string]topology.Interface{}
	for _, i := range o.Interfaces {
		ifs[i.Name] = i
	}
	sfp := ifs["sfp-sfpplus1"]
	if sfp.Type != "ether" || sfp.Speed != 10_000_000_000 || !sfp.Running || sfp.Bridge != "BR1" || sfp.PVID != 1 || sfp.Comment != "Switch2-Uplink" || sfp.MTU != 9000 {
		t.Errorf("sfp-sfpplus1 = %+v", sfp)
	}
	if ifs["BR1"].Type != "bridge" || ifs["LAN_VLAN"].Type != "vlan" || ifs["ether1"].Type != "ether" {
		t.Errorf("types: BR1 %q LAN_VLAN %q ether1 %q", ifs["BR1"].Type, ifs["LAN_VLAN"].Type, ifs["ether1"].Type)
	}

	if len(o.Addresses) != 1 || o.Addresses[0] != (topology.Address{Address: "10.0.10.2/24", Network: "10.0.10.0/24", Interface: "LAN_VLAN"}) {
		t.Errorf("addresses = %+v", o.Addresses)
	}
	if len(o.Routes) != 2 || !o.Routes[0].Default() || o.Routes[0].Gateway != "10.0.10.1" || o.Routes[0].Protocol != "static" ||
		!o.Routes[1].Connected || o.Routes[1].Interface != "LAN_VLAN" {
		t.Errorf("routes = %+v", o.Routes)
	}

	gw := slices.IndexFunc(o.ARP, func(a topology.ARPEntry) bool { return a.IP == "10.0.10.1" })
	if gw < 0 || !o.ARP[gw].Complete || o.ARP[gw].Interface != "LAN_VLAN" || o.ARP[gw].MAC == "" {
		t.Fatalf("ARP = %+v", o.ARP)
	}

	// LLDP: the router on ether1, MikroTik switches on the SFP+ uplinks,
	// and access points that send their port as a MAC with "eth0" as the
	// description.
	nb := map[string]topology.Neighbor{}
	for _, n := range o.Neighbors {
		nb[n.Identity] = n
	}
	if r := nb["rb4011"]; r.LocalInterface != "ether1" || r.RemoteInterface != "ether1" || r.Platform != "MikroTik" ||
		r.Version != "7.25" || r.MAC != o.ARP[gw].MAC || !slices.Contains(r.Capabilities, "router") {
		t.Errorf("rb4011 = %+v", r)
	}
	if s := nb["Switch2"]; s.LocalInterface != "sfp-sfpplus1" || s.RemoteInterface != "sfp-sfpplus1" || s.Board != "CRS328-24P-4S+" {
		t.Errorf("Switch2 = %+v", s)
	}
	if ap := nb["Ruckus-AP1"]; ap.LocalInterface != "ether3" || ap.RemoteInterface != "eth0" || ap.Address != "10.0.10.70" ||
		!slices.Equal(ap.Capabilities, []string{"wlan-ap", "router"}) || !slices.Equal(ap.Methods, []string{"lldp"}) {
		t.Errorf("Ruckus-AP1 = %+v", ap)
	}

	// FDB: the gateway's MAC is learned on the router port in VLAN 10.
	found := false
	for _, e := range o.FDB {
		if e.MAC == o.ARP[gw].MAC && e.VLAN == 10 {
			found = e.Interface == "ether1" && e.Dynamic && e.Bridge == "BR1"
		}
	}
	if !found {
		t.Error("the gateway MAC is not learned on ether1 in VLAN 10")
	}

	// VLANs come from the PVIDs, since RouterOS has no VLAN tables.
	v10 := slices.IndexFunc(o.VLANs, func(v topology.VLAN) bool { return v.ID == 10 })
	if v10 < 0 || !slices.Contains(o.VLANs[v10].Untagged, "ether2") || slices.Contains(o.VLANs[v10].Untagged, "ether1") {
		t.Errorf("VLANs = %+v", o.VLANs)
	}

	// The single-target link view sees the uplinks as reported links.
	links := topology.Links([]*topology.Observations{o})
	if !slices.ContainsFunc(links, func(l topology.Link) bool {
		return l.A.Interface == "sfp-sfpplus1" && l.B.Device == "Switch2" && l.Confidence == topology.Reported
	}) {
		t.Errorf("no reported link to Switch2: %+v", links)
	}
}

func TestCheckCRS328(t *testing.T) {
	m, _ := fixtureModule(t, crs328)
	res, err := m.Check(context.Background(), fixtureEnv(nil))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]module.Status{}
	for _, r := range res {
		if r.Module != "snmp" || r.Target != "switch1" {
			t.Errorf("%s: module %q target %q", r.ID, r.Module, r.Target)
		}
		got[r.ID] = r.Status
	}
	for id, want := range map[string]module.Status{
		"snmp.cpu": module.StatusPass, "snmp.memory": module.StatusPass, "snmp.storage": module.StatusWarn,
		"snmp.health": module.StatusPass, "snmp.firmware": module.StatusPass, "snmp.interface-errors": module.StatusPass,
		"snmp.bgp": module.StatusSkip, "snmp.ospf": module.StatusSkip, "snmp.bonds": module.StatusSkip,
	} {
		if got[id] != want {
			t.Errorf("%s = %s, want %s", id, got[id], want)
		}
	}
	// Thresholds come from vars like the other modules.
	res, err = m.Check(context.Background(), fixtureEnv(map[string]any{"temp_warn_c": 50}))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res {
		if r.ID == "snmp.health" && (r.Status != module.StatusWarn || !strings.Contains(r.Message, "cpu-temperature")) {
			t.Errorf("health with temp_warn_c 50 = %s %q", r.Status, r.Message)
		}
	}
}

func TestDiscoverCRS328(t *testing.T) {
	m, _ := fixtureModule(t, crs328)
	env := fixtureEnv(map[string]any{snmpc.VarVersion: "2c", "cpu_warn_pct": 50})
	ts, err := m.Discover(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 0 {
		t.Errorf("proposed %d targets", len(ts))
	}
	// A switch neighbour with an address is proposed with the seed's SNMP
	// settings, but not its check thresholds.
	d := &device{Neighbors: []topology.Neighbor{
		{Identity: "core1", Address: "192.0.2.10", Capabilities: []string{"bridge", "router"}, LocalInterface: "sfp1"},
		{Identity: "ap1", Address: "192.0.2.11", Capabilities: []string{"wlan-ap", "router"}},
	}}
	ts = proposals(d, env.Target)
	if len(ts) != 1 || ts[0].Name != "core1" || ts[0].Address != "192.0.2.10" || ts[0].Labels["discovered.via"] != "sfp1" {
		t.Fatalf("proposals = %+v", ts)
	}
	// Access points answer LLDP with an address but are not switches, and
	// the MikroTik neighbours here send no management address.
	for _, tg := range ts {
		if strings.HasPrefix(tg.Name, "Ruckus") {
			t.Errorf("proposed access point %s", tg.Name)
		}
		if tg.Transport != "snmp" || tg.Credentials != "keyring:switch1-snmp" || tg.Vars[snmpc.VarVersion] != "2c" || tg.Vars["cpu_warn_pct"] != nil {
			t.Errorf("target = %+v", tg)
		}
	}
}

func TestMissingCommunityFailsBeforeAnyPacket(t *testing.T) {
	m, st := fixtureModule(t, crs328)
	env := fixtureEnv(nil)
	env.Target.Credentials = ""
	if _, err := m.Collect(context.Background(), env); err == nil || !strings.Contains(err.Error(), "community") {
		t.Errorf("err = %v", err)
	}
	if len(st.Gets)+len(st.Walks) != 0 {
		t.Error("requests sent without a community")
	}
}

func TestRouteLimit(t *testing.T) {
	m, st := fixtureModule(t, crs328)
	f, err := m.Collect(context.Background(), fixtureEnv(map[string]any{"max_routes": 1}))
	if err != nil {
		t.Fatal(err)
	}
	un, _ := f.Data["unavailable"].(map[string]string)
	if !strings.Contains(un["ipCidrRouteTable"], "max_routes 1") {
		t.Errorf("unavailable = %v", un)
	}
	if _, ok := f.Data["routes"]; ok {
		t.Error("routes read over the limit")
	}
	for _, w := range st.Walks {
		if strings.HasPrefix(w, ".1.3.6.1.2.1.4.24.4.") {
			t.Errorf("walked %s over the route limit", w)
		}
	}
}

func TestRowLimit(t *testing.T) {
	m, _ := fixtureModule(t, crs328)
	f, err := m.Collect(context.Background(), fixtureEnv(map[string]any{"snmp_max_rows": 5}))
	if err != nil {
		t.Fatal(err)
	}
	un, _ := f.Data["unavailable"].(map[string]string)
	if !strings.Contains(un[cQFdbPort], "snmp_max_rows 5") {
		t.Errorf("unavailable = %v", un)
	}
	if fdb, _ := f.Data["fdb"].([]any); len(fdb) > 5 {
		t.Errorf("%d FDB entries over the row limit", len(fdb))
	}
}

func TestScrubberIsConsistent(t *testing.T) {
	s := newScrubber()
	raw := s.pdu(snmpc.PDU{OID: cIfPhysAddress + ".1", Type: snmpc.OctetString, Bytes: []byte{0xc4, 0xad, 0x34, 0xf6, 0x8d, 0x9c}})
	text := s.pdu(snmpc.PDU{OID: oLldpLocChassisID, Type: snmpc.OctetString, Bytes: []byte("C4:AD:34:F6:8D:9C")})
	idx := s.pdu(snmpc.PDU{OID: cQFdbPort + ".10.196.173.52.246.141.156", Type: snmpc.Integer, Int: 3})
	name := s.pdu(snmpc.PDU{OID: cLldpLocPortID + ".1", Type: snmpc.OctetString, Bytes: []byte("ether1")})
	serial := s.pdu(snmpc.PDU{OID: oMtxrSerial, Type: snmpc.OctetString, Bytes: []byte("D41D0BAE11CF")})
	m := mac(raw)
	if m == "c4:ad:34:f6:8d:9c" || mac(text) != m || macFromArcs(arcs(strings.TrimPrefix(idx.OID, cQFdbPort+".10."))) != m {
		t.Errorf("raw %s text %s index %s", m, mac(text), idx.OID)
	}
	if string(name.Bytes) != "ether1" || string(serial.Bytes) != "SCRUBBED0001" {
		t.Errorf("name %q serial %q", name.Bytes, serial.Bytes)
	}
	v6 := s.pdu(snmpc.PDU{OID: cIPAddressIfIndex + ".2.16.32.1.4.112.0.1.0.0.0.0.0.0.0.0.0.1", Type: snmpc.Integer, Int: 3})
	if !strings.HasSuffix(v6.OID, ".2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1") {
		t.Errorf("v6 index = %s", v6.OID)
	}
}

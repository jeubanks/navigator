package snmp

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/topology"
)

// generic is a hand-written walk of a Cisco-style distribution switch that
// covers the MIBs switch1 does not implement.
const generic = "testdata/generic"

func genericDevice(t *testing.T) *device {
	t.Helper()
	m, _ := fixtureModule(t, generic)
	d, _, err := m.load(context.Background(), fixtureEnv(nil))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func jsonEq(t *testing.T, what string, got, want any) {
	t.Helper()
	g, _ := json.Marshal(got)
	w, _ := json.Marshal(want)
	if string(g) != string(w) {
		t.Errorf("%s =\n%s\nwant\n%s", what, g, w)
	}
}

func TestGenericIdentity(t *testing.T) {
	d := genericDevice(t)
	if d.Name != "dist1.example.net" || d.Vendor != "Cisco" || d.OS != "IOS XE" || d.Version != "17.3.4" ||
		d.Model != "C9300-24T" || d.Serial != "FOC1234X0AB" || d.UptimeSeconds != 3600 || d.Role != "switch" ||
		d.ChassisMAC != "00:1b:2c:00:00:01" || d.Location != "Lab rack 4" {
		t.Errorf("device = %+v", d)
	}
	if d.CPU == nil || d.CPU.LoadPct != 20 || d.CPU.Count != 2 || d.Memory.FreePct() != 50 || d.Storage != nil {
		t.Errorf("cpu %+v memory %+v storage %+v", d.CPU, d.Memory, d.Storage)
	}
	jsonEq(t, "health", d.Health, []healthFact{
		{Name: "Temp Inlet", Value: 41.5, Unit: "C", State: "ok", OK: true},
		{Name: "12V rail", Value: 12.1, Unit: "V", State: "nonoperational"},
	})
}

func TestGenericInterfaces(t *testing.T) {
	d := genericDevice(t)
	gi1 := d.iface(1)
	if gi1.Name != "Gi1/0/1" || gi1.Descr != "GigabitEthernet1/0/1" || gi1.Speed != 1_000_000_000 || gi1.Duplex != "full" ||
		gi1.RxPackets != 600 || gi1.TxBytes != 200000 || gi1.Alias != "to core2" {
		t.Errorf("Gi1/0/1 = %+v", gi1)
	}
	if gi4 := d.iface(8); gi4.Running || !gi4.Disabled {
		t.Errorf("Gi1/0/4 = %+v", gi4)
	}
	if po := d.iface(4); po.Type != "bond" || po.Speed != 2_000_000_000 {
		t.Errorf("Po1 = %+v", po)
	}
	jsonEq(t, "bonds", d.Bonds, []topology.LAG{{
		Name: "Po1", Mode: "802.3ad", LACPRate: "fast", ActorSystem: "00:1b:2c:00:00:01",
		Members: []topology.LAGMember{
			{Interface: "Gi1/0/1", LinkUp: true, Aggregated: ptr(true), PartnerSystem: "00:1b:2c:99:00:01", PartnerKey: 7, ActorKey: 1},
			{Interface: "Gi1/0/2", LinkUp: true, Aggregated: ptr(false), PartnerSystem: "00:1b:2c:99:00:01", PartnerKey: 7, ActorKey: 1},
		},
	}})
	jsonEq(t, "vlans", d.VLANs, []topology.VLAN{
		{ID: 10, Name: "users", Tagged: []string{"Po1"}, Untagged: []string{"Gi1/0/3"}},
		{ID: 20, Name: "servers", Tagged: []string{"Po1"}},
		{ID: 30, Name: "unused"},
	})
	// FDB IDs map to VLANs through dot1qVlanFdbId.
	jsonEq(t, "fdb", d.FDB, []topology.FDBEntry{
		{MAC: "00:1b:2c:00:00:01", VLAN: 10, Local: true},
		{MAC: "aa:bb:cc:00:00:01", VLAN: 10, Interface: "Gi1/0/3", Dynamic: true},
		{MAC: "aa:bb:cc:00:00:02", VLAN: 20, Interface: "Po1", Dynamic: true},
	})
}

func TestGenericL3(t *testing.T) {
	d := genericDevice(t)
	jsonEq(t, "addresses", d.Addresses, []topology.Address{
		{Address: "10.1.10.1/24", Network: "10.1.10.0/24", Interface: "Vl10"},
		{Address: "10.1.20.1/24", Network: "10.1.20.0/24", Interface: "Vl20"},
		{Address: "192.0.2.1/32", Network: "192.0.2.1/32", Interface: "Lo0"},
		{Address: "2001:db8:10::1/64", Network: "2001:db8:10::/64", Interface: "Vl10"},
		{Address: "fe80::21b:2cff:fe00:1/64", Network: "fe80::/64", Interface: "Vl10", Dynamic: true},
	})
	jsonEq(t, "arp", d.ARP, []topology.ARPEntry{
		{IP: "10.1.10.50", MAC: "aa:bb:cc:00:00:01", Interface: "Vl10", Dynamic: true, Complete: true},
		{IP: "10.1.20.2", MAC: "aa:bb:cc:00:00:02", Interface: "Vl20", Complete: true},
		{IP: "10.1.20.9", Interface: "Vl20", Dynamic: true},
		{IP: "2001:db8:10::50", MAC: "aa:bb:cc:00:00:01", Interface: "Vl10", Dynamic: true, Complete: true},
	})
	jsonEq(t, "routes", d.Routes, []topology.Route{
		{Destination: "0.0.0.0/0", Gateway: "10.1.10.253", Interface: "Vl10", Gateways: []string{"10.1.10.253", "10.1.10.254"}, Active: true, ECMP: true, Protocol: "static"},
		{Destination: "10.1.10.0/24", Interface: "Vl10", Active: true, Connected: true, Protocol: "connect"},
		{Destination: "198.51.100.0/24", Gateway: "10.1.20.2", Interface: "Vl20", Active: true, Protocol: "bgp"},
		{Destination: "2001:db8:10::/64", Interface: "Vl10", Active: true, Connected: true, Protocol: "connect"},
	})
	if !slices.Equal(d.DefaultGateways, []string{"10.1.10.253", "10.1.10.254"}) {
		t.Errorf("default gateways = %v", d.DefaultGateways)
	}
}

func TestGenericRouting(t *testing.T) {
	d := genericDevice(t)
	jsonEq(t, "bgp", d.Routing.BGP, []topology.BGPPeer{
		{LocalAS: 65001, RemoteAS: 65002, LocalAddress: "10.1.20.1", RemoteAddress: "10.1.20.2", RemoteID: "10.255.0.2", State: "established", Established: true, UptimeSeconds: 3600},
		{LocalAS: 65001, RemoteAS: 65003, RemoteAddress: "10.1.20.3", State: "active"},
		{LocalAS: 65001, RemoteAS: 65004, RemoteAddress: "10.1.20.4", State: "idle", Disabled: true},
	})
	lsa12, lsa3 := 12, 3
	jsonEq(t, "ospf", d.Routing.OSPF, &topology.OSPF{
		Instances: []topology.OSPFInstance{{Version: 2, RouterID: "10.255.0.1", Areas: []topology.OSPFArea{
			{ID: "0.0.0.0", Type: "default", LSAs: &lsa12}, {ID: "0.0.0.1", Type: "stub", LSAs: &lsa3},
		}}},
		Interfaces: []topology.OSPFInterface{{Area: "0.0.0.0", Interface: "Vl10", Address: "10.1.10.1", NetworkType: "broadcast", State: "dr", Cost: 10, Priority: 1, DR: "10.1.10.1", BDR: "10.1.10.2"}},
		Neighbors:  []topology.OSPFNeighbor{{Area: "0.0.0.0", Interface: "Vl10", Address: "10.1.10.2", RouterID: "10.255.0.2", State: "full", Role: "bdr", Priority: 1, StateChanges: 6}},
	})
}

func TestGenericNeighbors(t *testing.T) {
	d := genericDevice(t)
	// LLDP and CDP hear the same neighbour on the same port: one entry,
	// matched on the host name without its domain.
	jsonEq(t, "neighbors", d.Neighbors, []topology.Neighbor{{
		LocalInterface: "Gi1/0/1", Identity: "core2", RemoteInterface: "Gi1/0/24", Address: "10.1.1.2",
		MAC: "00:1b:2c:99:00:01", Platform: "cisco WS-C3850-24T", Version: "15.2(7)E3",
		SystemDesc: "Cisco IOS Software, Version 15.2(7)E3", Capabilities: []string{"bridge", "router", "switch"},
		Methods: []string{"cdp", "lldp"},
	}})
}

func TestGenericChecks(t *testing.T) {
	m, _ := fixtureModule(t, generic)
	res, err := m.Check(context.Background(), fixtureEnv(nil))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]module.Status{}
	for _, r := range res {
		got[r.ID] = r.Status
	}
	for id, want := range map[string]module.Status{
		"snmp.cpu": module.StatusPass, "snmp.memory": module.StatusPass, "snmp.storage": module.StatusSkip,
		"snmp.health": module.StatusFail, "snmp.interface-errors": module.StatusWarn,
		"snmp.bgp": module.StatusFail, "snmp.ospf": module.StatusPass, "snmp.bonds": module.StatusWarn,
	} {
		if got[id] != want {
			t.Errorf("%s = %s, want %s", id, got[id], want)
		}
	}
	if _, ok := got["snmp.firmware"]; ok {
		t.Error("firmware check on a device that reports no firmware")
	}
}

func ptr[T any](v T) *T { return &v }

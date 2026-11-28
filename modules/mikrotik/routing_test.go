package mikrotik

import (
	"context"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/netcheck"
	"github.com/jeubanks/navigator/pkg/topology"
)

// The records below follow the RouterOS v7 and v6 menu formats; switch1
// runs no BGP, OSPF or bonds, so there is no recording of them.
func routerSnapshot() *snapshot {
	return &snapshot{
		data: map[string][]record{
			pIdentity: {{"name": "edge-1"}},
			pResource: {{"version": "7.16.1 (stable)", "uptime": "1w"}},
			pInterface: {
				{"name": "sfp1", "type": "ether", "running": "true"},
				{"name": "sfp2", "type": "ether", "running": "true"},
				{"name": "ether8", "type": "ether", "running": "false"},
				{"name": "bond1", "type": "bond", "running": "true"},
			},
			pBonding: {{"name": "bond1", "mode": "802.3ad", "slaves": "sfp1,sfp2,ether8", "lacp-rate": "1sec", "transmit-hash-policy": "layer-3-and-4", "min-links": "1"}},
			pVRF:     {{"name": "main", "interfaces": "all"}, {"name": "cust-a", "interfaces": "vlan100,vlan101"}},
			pRoutingTable: {
				{"name": "main", "fib": "true"},
				{"name": "cust-a", "fib": "true", "dynamic": "true"},
			},
			pRoute: {
				{"dst-address": "0.0.0.0/0", "gateway": "192.0.2.1", "immediate-gw": "192.0.2.1%sfp1", "active": "true", "bgp": "true", "ecmp": "true", "routing-table": "main", "distance": "20"},
				{"dst-address": "0.0.0.0/0", "gateway": "192.0.2.5", "immediate-gw": "192.0.2.5%sfp2", "active": "true", "bgp": "true", "ecmp": "true", "routing-table": "main", "distance": "20"},
				{"dst-address": "10.1.0.0/16", "gateway": "10.0.0.2", "active": "true", "ospf": "true", "routing-table": "main"},
				{"dst-address": "172.16.0.0/24", "gateway": "vlan100", "active": "true", "connect": "true", "routing-table": "cust-a"},
			},
			pBGPConn: {
				{"name": "isp-a", "remote.address": "192.0.2.1", "remote.as": "64500", "local.role": "ebgp", "as": "65001"},
				{"name": "isp-b", "remote.address": "192.0.2.5/32", "remote.as": "64501", "as": "65001"},
				{"name": "ibgp", "remote.address": "10.0.0.2", "remote.as": "65001", "as": "65001", "disabled": "true"},
			},
			pBGPSession: {
				{"name": "isp-a-1", "remote.address": "192.0.2.1", "remote.as": "64500", "remote.id": "198.51.100.1", "local.address": "192.0.2.2", "local.as": "65001", "established": "true", "uptime": "1970-01-02 03:04:05", "prefix-count": "950000", "remote.afi": "ip"},
				{"name": "isp-b-1", "remote.address": "192.0.2.5", "remote.as": "64501", "established": "false", "state": "active"},
			},
			pOSPFInst:  {{"name": "default-v2", "version": "2", "router-id": "10.0.0.1", "vrf": "main"}},
			pOSPFArea:  {{"name": "backbone", "area-id": "0.0.0.0", "instance": "default-v2", "type": "default"}},
			pOSPFIface: {{"address": "10.0.0.1%vlan10", "area": "backbone", "instance": "default-v2", "state": "dr", "network-type": "broadcast", "cost": "10", "priority": "1", "dr": "10.0.0.1", "bdr": "10.0.0.2"}},
			pOSPFNbr: {
				{"instance": "default-v2", "area": "backbone", "address": "10.0.0.2%vlan10", "router-id": "10.0.0.2", "state": "Full", "state-changes": "6", "adjacency": "3d", "dr": "10.0.0.1", "bdr": "10.0.0.2"},
				{"instance": "default-v2", "area": "backbone", "address": "10.0.0.3%vlan10", "router-id": "10.0.0.3", "state": "ExStart", "dr": "10.0.0.1", "bdr": "10.0.0.2"},
			},
			pOSPFLSA: {{"instance": "default-v2", "area": "backbone", "type": "router"}, {"instance": "default-v2", "area": "backbone", "type": "network"}},
		},
		bondMembers: map[string][]record{"bond1": {
			{"interface": "sfp1", "active": "true", "partner-sys-id": "02:00:00:00:00:aa", "partner-key": "15", "actor-key": "9"},
			{"interface": "sfp2", "active": "false", "partner-sys-id": "00:00:00:00:00:00", "partner-key": "0"},
		}},
	}
}

func TestParseRoutingV7(t *testing.T) {
	d := parse(routerSnapshot())
	rt := d.Routing
	if rt == nil || rt.Daemon != "routeros" {
		t.Fatalf("routing = %+v", rt)
	}
	if len(rt.Tables) != 2 || rt.Tables[0].Name != "cust-a" || rt.Tables[0].VRF != "cust-a" || rt.Tables[1].Routes != 3 || rt.Tables[1].ECMPRoutes != 2 {
		t.Errorf("tables = %+v", rt.Tables)
	}
	if d.Routes[0].Protocol != "bgp" || !d.Routes[0].ECMP || d.Routes[3].VRF != "cust-a" || d.Routes[2].Protocol != "ospf" {
		t.Errorf("routes = %+v", d.Routes)
	}
	if len(d.DefaultGateways) != 2 {
		t.Errorf("default gateways = %v", d.DefaultGateways)
	}

	if len(rt.BGP) != 3 {
		t.Fatalf("bgp = %+v", rt.BGP)
	}
	byName := map[string]topology.BGPPeer{}
	for _, p := range rt.BGP {
		byName[p.Name] = p
	}
	a := byName["isp-a"]
	if !a.Established || a.State != "established" || a.RemoteAS != 64500 || a.LocalAS != 65001 || a.UptimeSeconds != 86400+3*3600+4*60+5 || a.PrefixesReceived == nil || *a.PrefixesReceived != 950000 || a.PrefixesSent != nil || a.RemoteID != "198.51.100.1" {
		t.Errorf("isp-a = %+v", a)
	}
	if b := byName["isp-b"]; b.Established || b.State != "active" || b.RemoteAddress != "192.0.2.5" {
		t.Errorf("isp-b = %+v", b)
	}
	if c := byName["ibgp"]; !c.Disabled || c.State != "idle" {
		t.Errorf("ibgp = %+v", c)
	}

	o := rt.OSPF
	if o == nil || len(o.Instances) != 1 || o.Instances[0].RouterID != "10.0.0.1" || len(o.Instances[0].Areas) != 1 || *o.Instances[0].Areas[0].LSAs != 2 {
		t.Fatalf("ospf = %+v", o)
	}
	if o.Interfaces[0].Interface != "vlan10" || o.Interfaces[0].State != "dr" {
		t.Errorf("ospf interfaces = %+v", o.Interfaces)
	}
	if n := o.Neighbors[0]; n.Interface != "vlan10" || n.Address != "10.0.0.2" || n.State != "full" || n.Role != "bdr" || n.UptimeSeconds != 3*86400 {
		t.Errorf("neighbor = %+v", n)
	}

	l := d.Bonds[0]
	if l.Mode != "802.3ad" || l.LACPRate != "fast" || l.HashPolicy != "layer-3-and-4" || len(l.Members) != 3 {
		t.Fatalf("bond = %+v", l)
	}
	if m := l.Members[0]; !m.LinkUp || m.Aggregated == nil || !*m.Aggregated || m.PartnerKey != 15 {
		t.Errorf("sfp1 = %+v", m)
	}
	if m := l.Members[2]; m.LinkUp || m.Aggregated != nil {
		t.Errorf("ether8 = %+v", m)
	}

	results := map[string]module.Status{
		"bgp":   netcheck.BGP("b", rt.BGP).Status,
		"ospf":  netcheck.OSPF("o", rt.OSPF).Status,
		"bonds": netcheck.LAGs("l", d.Bonds).Status,
	}
	for k, want := range map[string]module.Status{"bgp": module.StatusFail, "ospf": module.StatusFail, "bonds": module.StatusWarn} {
		if results[k] != want {
			t.Errorf("%s check = %s, want %s", k, results[k], want)
		}
	}
}

func TestParseRoutingV6(t *testing.T) {
	s := &snapshot{data: map[string][]record{
		pIdentity: {{"name": "old"}},
		pResource: {{"version": "6.49.10 (long-term)"}},
		pBGPPeer: {
			{"name": "up", "remote-address": "192.0.2.9", "remote-as": "64510", "state": "established", "uptime": "2d03:00:00", "prefix-count": "12"},
			{"name": "down", "remote-address": "192.0.2.13", "remote-as": "64511", "state": "connect"},
		},
		pOSPFInst:  {{"name": "default", "router-id": "10.9.9.9"}},
		pOSPFNbr:   {{"instance": "default", "router-id": "10.9.9.8", "address": "10.9.0.2", "interface": "ether2", "state": "2-Way", "dr-address": "10.9.0.1", "backup-dr-address": "10.9.0.3"}},
		pOSPFIface: {{"interface": "ether2", "state": "other", "network-type": "broadcast"}},
	}}
	rt := parse(s).Routing
	if len(rt.BGP) != 2 || !rt.BGP[1].Established || rt.BGP[1].UptimeSeconds != 2*86400+3*3600 || *rt.BGP[1].PrefixesReceived != 12 || rt.BGP[0].State != "connect" {
		t.Errorf("bgp = %+v", rt.BGP)
	}
	if n := rt.OSPF.Neighbors[0]; n.State != "2-way" || n.Role != "drother" {
		t.Errorf("neighbor = %+v", n)
	}
	// DROther to DROther in 2-Way is normal on a broadcast network.
	if r := netcheck.OSPF("o", rt.OSPF); r.Status != module.StatusPass {
		t.Errorf("ospf check = %+v", r)
	}
}

func TestNoRoutingOnSwitch(t *testing.T) {
	if d := parse(&snapshot{data: loadFixture(t, crs328)}); d.Routing != nil {
		t.Errorf("routing = %+v", d.Routing)
	}
}

// A router holding a full table: BGP routes are left out of the route
// read and the reason is recorded.
func TestMaxRoutes(t *testing.T) {
	src := &fakeSource{data: routerSnapshot().data}
	s, err := read(context.Background(), src, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s.unavailable[pRoute+" bgp"], "950000 prefixes") {
		t.Errorf("unavailable = %v", s.unavailable)
	}
	if !src.asked[pRoute+noBGP] || src.asked[pRoute] {
		t.Errorf("asked = %v", src.asked)
	}
	if jsonCommand(pRoute+noBGP) != ":put [:serialize to=json [/ip route print detail as-value where !bgp]]" {
		t.Error(jsonCommand(pRoute + noBGP))
	}
	if bondCommand(`b"1$x`) != `:put [:serialize to=json [/interface bonding monitor-slaves bond="b\"1\$x" once as-value]]` {
		t.Error(bondCommand(`b"1$x`))
	}
}

type fakeSource struct {
	data  map[string][]record
	asked map[string]bool
}

func (*fakeSource) name() string { return "fake" }

func (f *fakeSource) get(_ context.Context, path string) ([]record, error) {
	if f.asked == nil {
		f.asked = map[string]bool{}
	}
	f.asked[path] = true
	base, _, _ := strings.Cut(path, "?")
	rs, ok := f.data[base]
	if !ok {
		return nil, errNotFound
	}
	return rs, nil
}

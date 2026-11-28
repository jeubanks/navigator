package linux

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/pkg/topology"
)

// TestMapDebian maps the Debian fixture: an LACP bond whose two members
// each hear the same switch over LLDP, a VLAN on the bond in a bridge, and
// a VM on the bridge.
func TestMapDebian(t *testing.T) {
	env, _ := sshHost(t, "debian12", nil)
	o, err := New().Map(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if o.Device.Name != "edge-1" || o.Device.Role != topology.RoleHost || o.Device.OS == "" || o.Device.Version != "12" {
		t.Errorf("device = %+v", o.Device)
	}
	byName := map[string]topology.Interface{}
	for _, i := range o.Interfaces {
		byName[i.Name] = i
	}
	if b := byName["bond0"]; !slices.Equal(b.Members, []string{"eno1", "eno2"}) || b.Type != "bond" {
		t.Errorf("bond0 = %+v", b)
	}
	if v := byName["bond0.100"]; v.Bridge != "br0" || v.Parent != "bond0" || v.VLANID != 100 {
		t.Errorf("bond0.100 = %+v", v)
	}
	if len(o.LAGs) != 1 || o.LAGs[0].Name != "bond0" {
		t.Errorf("lags = %+v", o.LAGs)
	}
	if len(o.Neighbors) != 2 {
		t.Fatalf("neighbors = %+v", o.Neighbors)
	}
	n := o.Neighbors[1]
	if n.LocalInterface != "eno2" || n.Identity != "sw-core" || n.RemoteInterface != "ether2" || n.Address != "192.0.2.1" ||
		n.Platform != "MikroTik" || !slices.Equal(n.Capabilities, []string{"bridge", "router"}) || n.MAC != "02:00:00:00:01:00" {
		t.Errorf("neighbor = %+v", n)
	}
	if len(o.FDB) != 6 { // the NIC's own "self" entry is dropped
		t.Errorf("fdb = %+v", o.FDB)
	}
	if len(o.ARP) != 2 || !o.ARP[0].Complete {
		t.Errorf("arp = %+v", o.ARP)
	}
	var def bool
	for _, r := range o.Routes {
		if r.Default() && r.Gateway == "192.0.2.1" {
			def = true
		}
		if r.Destination == "198.51.100.0/24" {
			t.Errorf("blackhole route kept: %+v", r)
		}
	}
	if !def {
		t.Errorf("routes = %+v", o.Routes)
	}
}

// TestMapRocky maps the Rocky recording: no lldpd, no bridge, one NIC.
func TestMapRocky(t *testing.T) {
	env, _ := sshHost(t, "rocky10", nil)
	o, err := New().Map(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if o.Device.Name != "navdev" || len(o.Neighbors) != 0 || len(o.FDB) != 0 {
		t.Errorf("observations = %+v", o)
	}
	if len(o.ARP) != 4 || o.ARP[2].Complete {
		t.Errorf("arp = %+v", o.ARP)
	}
	// lldpd runs but its socket is root-only: say so.
	if len(o.Notes) != 1 || !strings.Contains(o.Notes[0], "_lldpd group") {
		t.Errorf("notes = %v", o.Notes)
	}
	if !slices.Contains(o.Device.MACs, "52:54:00:12:34:56") {
		t.Errorf("macs = %v", o.Device.MACs)
	}
	var addrs []string
	for _, a := range o.Addresses {
		addrs = append(addrs, a.Address)
	}
	if !slices.Contains(addrs, "10.0.10.87/24") || slices.Contains(addrs, "127.0.0.1/8") {
		t.Errorf("addresses = %v", addrs)
	}
}

// The Debian host and its switch, mapped together: the two LLDP member
// links fold into one LAG link, the VM behind the host's bridge is placed
// on the host, and LAN MACs the host learned on its uplink are not.
func TestMapDebianWithSwitch(t *testing.T) {
	env, _ := sshHost(t, "debian12", nil)
	host, err := New().Map(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	sw := &topology.Observations{
		Source: "sw-core",
		Device: topology.DeviceInfo{Name: "sw-core", Role: topology.RoleSwitch, ChassisMAC: "02:00:00:00:01:00"},
		Interfaces: []topology.Interface{
			{Name: "ether1", MAC: "02:00:00:00:01:01"}, {Name: "ether2", MAC: "02:00:00:00:01:02"},
			{Name: "bond-srv1", Type: "bond", Members: []string{"ether1", "ether2"}},
		},
		Addresses: []topology.Address{{Address: "192.0.2.1/24", Interface: "bridge"}},
		FDB: []topology.FDBEntry{
			{MAC: "52:54:00:aa:00:01", Interface: "bond-srv1", Bridge: "bridge"},
			{MAC: "02:00:00:00:40:01", Interface: "bond-srv1", Bridge: "bridge"},
		},
	}
	s := topology.Build([]*topology.Observations{host, sw}, topology.BuildOptions{})
	if s.Root != "sw-core" {
		t.Errorf("root = %q", s.Root)
	}
	var lag, vm int
	for _, l := range s.Links {
		switch {
		case l.Kind == topology.LinkLAG:
			lag++
			if l.Confidence != topology.Reported || len(l.Members) != 2 || l.A.Interface != "bond0" && l.B.Interface != "bond0" {
				t.Errorf("lag = %+v", l)
			}
		case l.B.MAC == "02:00:00:00:40:01":
			vm++
			if l.A.Device != "debian12" || l.A.Interface != "vnet0" || l.Confidence != topology.Inferred {
				t.Errorf("vm link = %+v", l)
			}
		default:
			t.Errorf("unexpected link %+v", l)
		}
	}
	if lag != 1 || vm != 1 {
		t.Errorf("links = %+v", s.Links)
	}
}

// With sudo, lldpctl reads the daemon (recorded on navdev with lldpd
// running and no neighbour in its table yet).
func TestMapRockySudoLLDP(t *testing.T) {
	env, _ := sshHost(t, "rocky10", map[string]any{"sudo": true})
	o, err := New().Map(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(o.Notes) != 0 || len(o.Neighbors) != 0 {
		t.Errorf("notes = %v, neighbors = %+v", o.Notes, o.Neighbors)
	}
}

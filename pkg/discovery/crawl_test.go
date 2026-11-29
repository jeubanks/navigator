package discovery

import (
	"slices"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/topology"
)

func TestScope(t *testing.T) {
	s, err := ParseScope([]string{"10.0.10.0/24,10.0.20.5", "2001:db8::/48"})
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]bool{"10.0.10.9": true, "10.0.20.5": true, "10.0.20.6": false, "2001:db8::1": true, "nope": false, "": false} {
		if s.Contains(addr) != want {
			t.Errorf("Contains(%q) = %v", addr, !want)
		}
	}
	if _, err := ParseScope([]string{"10.0.0.0/33"}); err == nil {
		t.Error("bad CIDR accepted")
	}
	got := Connected([]*topology.Observations{{Addresses: []topology.Address{
		{Address: "10.0.10.2/24"}, {Address: "127.0.0.1/8"}, {Address: "fe80::1/64"}, {Address: "172.16.4.1/12"}, {Address: "10.0.10.3/24"},
	}}})
	if got.String() != "10.0.10.0/24, 172.16.0.0/16" {
		t.Errorf("Connected = %s", got)
	}
}

// switch1 as recorded: three RouterOS neighbours (one heard on several
// interfaces), three Ruckus APs, and a Linux host.
func seen() []*topology.Observations {
	return []*topology.Observations{{
		Source:    "switch1",
		Device:    topology.DeviceInfo{Name: "Switch1", ChassisMAC: "02:00:00:00:01:00"},
		Addresses: []topology.Address{{Address: "10.0.10.2/24"}},
		Neighbors: []topology.Neighbor{
			{LocalInterface: "ether1", Identity: "rb4011", Platform: "MikroTik", Capabilities: []string{"bridge", "router"}, Methods: []string{"lldp"}},
			{LocalInterface: "MGMT_VLAN", Identity: "rb4011", Platform: "MikroTik", Address: "10.0.1.1", Board: "RB4011iGS+", Methods: []string{"cdp", "mndp"}},
			{LocalInterface: "LAN_VLAN", Identity: "rb4011", Platform: "MikroTik", Address: "10.0.10.1", Methods: []string{"mndp"}},
			{LocalInterface: "ether3", Identity: "Ruckus-AP1", Platform: "Ruckus", SystemDesc: "Ruckus R710 Multimedia Hotzone Wireless AP", Address: "10.0.10.70", Capabilities: []string{"bridge", "wlan-ap"}, Methods: []string{"lldp"}},
			{LocalInterface: "sfp-sfpplus1", Identity: "Switch2", Platform: "MikroTik", Address: "10.0.10.3", Methods: []string{"lldp"}},
			{LocalInterface: "sfp-sfpplus2", Identity: "Garage", SystemDesc: "MikroTik RouterOS 7.24.2 CRS318", Address: "10.0.10.4", Methods: []string{"lldp"}},
			{LocalInterface: "ether9", Identity: "pve1", SystemDesc: "Debian GNU/Linux 13 Linux 6.8.12-pve", Address: "10.0.10.20", Capabilities: []string{"bridge"}, Methods: []string{"lldp"}},
			{LocalInterface: "ether10", Identity: "printer", Address: "10.0.10.250", Methods: []string{"lldp"}},
			{LocalInterface: "ether11", Identity: "Switch1", MAC: "02:00:00:00:01:00", Methods: []string{"lldp"}}, // itself
		},
	}}
}

func TestNeighbors(t *testing.T) {
	cs := Neighbors(seen())
	var got []string
	for _, c := range cs {
		got = append(got, c.Name+"/"+c.Platform+"/"+strings.Join(c.Addresses, "+"))
	}
	want := []string{"rb4011/routeros/10.0.1.1+10.0.10.1", "Ruckus-AP1//10.0.10.70", "Switch2/routeros/10.0.10.3", "Garage/routeros/10.0.10.4", "pve1/linux/10.0.10.20", "printer//10.0.10.250"}
	if !slices.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
	if c := cs[0]; len(c.SeenBy) != 3 || c.Model != "RB4011iGS+" || !slices.Equal(c.Methods, []string{"lldp", "cdp", "mndp"}) {
		t.Errorf("rb4011 = %+v", c)
	}
}

func TestPlan(t *testing.T) {
	inv := &inventory.Inventory{
		Targets: []inventory.Target{
			{Name: "switch1", Address: "10.0.10.2"},
			{Name: "garage-sw", Address: "10.0.10.4"}, // Garage, by address
			{Name: "Switch2", Address: "10.0.99.3"},   // by name, address outside the scope
		},
		Discovery: inventory.Discovery{Credentials: map[string][]inventory.Login{"linux": {{Credentials: "agent"}}}},
	}
	scope, _ := ParseScope([]string{"10.0.10.0/24"})
	ignore, _ := ParseScope([]string{"10.0.10.250"})
	p := &Planner{Inventory: inv, Scope: scope, Ignore: ignore, Mapped: map[string]bool{"switch1": true}, Network: "home", Date: "2026-11-28"}
	plan := p.Plan(Neighbors(seen()))

	var next []string
	for _, n := range plan.Next {
		s := n.Target.Name
		if n.Candidate != nil {
			s += "(new " + n.Target.Address + ")"
		}
		next = append(next, s)
	}
	// Switch2 is in the inventory and heard at 10.0.10.3, inside the
	// scope, so it is mapped (with its inventory address); pve1 is new
	// and linux has a discovery credential.
	if !slices.Equal(next, []string{"Switch2", "garage-sw", "pve1(new 10.0.10.20)"}) {
		t.Errorf("next = %v", next)
	}
	if len(plan.Proposals) != 1 || plan.Proposals[0].Target.Name != "rb4011" || plan.Proposals[0].Target.Address != "10.0.10.1" {
		t.Fatalf("proposals = %+v", plan.Proposals)
	}
	pr := plan.Proposals[0].Target
	if pr.Kind != inventory.KindSwitch || pr.Platform != "routeros" || pr.Labels["site"] != "home" || pr.Labels["discovered.by"] != "switch1" ||
		pr.Labels["discovered.at"] != "2026-11-28" || !pr.InGroup("discovered") || !strings.Contains(plan.Proposals[0].Reason, "credentials") {
		t.Errorf("rb4011 proposal = %+v (%s)", pr, plan.Proposals[0].Reason)
	}
	if len(plan.Unsupported) != 1 || plan.Unsupported[0].Name != "Ruckus-AP1" || plan.Ignored != 1 {
		t.Errorf("unsupported %+v, ignored %d", plan.Unsupported, plan.Ignored)
	}

	// Outside the scope nothing is mapped, and a proposal says why.
	p.Scope, _ = ParseScope([]string{"192.168.0.0/16"})
	plan = p.Plan(Neighbors(seen()))
	if len(plan.Next) != 0 || plan.OutOfScope != 4 {
		t.Errorf("out of scope: next %+v, %d", plan.Next, plan.OutOfScope)
	}
}

func TestUniqueName(t *testing.T) {
	p := &Planner{Inventory: &inventory.Inventory{Targets: []inventory.Target{{Name: "sw"}, {Name: "sw-2"}}}}
	if got := p.uniqueName("SW"); got != "SW-3" {
		t.Errorf("uniqueName = %q", got)
	}
}

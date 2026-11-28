package topology

import (
	"testing"
)

func TestNormalizeMAC(t *testing.T) {
	for in, want := range map[string]string{
		"C4:AD:34:F6:8D:9C": "c4:ad:34:f6:8d:9c",
		"c4-ad-34-f6-8d-9c": "c4:ad:34:f6:8d:9c",
		"c4ad.34f6.8d9c":    "c4:ad:34:f6:8d:9c",
		"c4ad34f68d9c":      "c4:ad:34:f6:8d:9c",
		"c4:ad:34":          "",
		"zz:ad:34:f6:8d:9c": "",
	} {
		if got := NormalizeMAC(in); got != want {
			t.Errorf("NormalizeMAC(%q) = %q, want %q", in, got, want)
		}
	}
}

// Two switches that hear each other over LLDP, a third neighbour only one
// of them hears, an edge host, an unmanaged segment and an ARP-only host.
func lab() []*Observations {
	core := &Observations{
		Source: "core", Device: DeviceInfo{Name: "core", ChassisMAC: "02:00:00:00:01:00"},
		Interfaces: []Interface{
			{Name: "sfp1", MAC: "02:00:00:00:01:01"},
			{Name: "ether2", MAC: "02:00:00:00:01:02"},
			{Name: "ether3", MAC: "02:00:00:00:01:03"},
			{Name: "vlan10", Type: "vlan"},
		},
		Addresses: []Address{{Address: "10.0.0.1/24", Interface: "vlan10"}},
		Neighbors: []Neighbor{
			{LocalInterface: "sfp1", Identity: "leaf", RemoteInterface: "sfp1", MAC: "02:00:00:00:02:01", Methods: []string{"lldp", "mndp"}},
			{LocalInterface: "ether3", Identity: "ap-1", RemoteInterface: "eth0", MAC: "02:00:00:00:09:01", Capabilities: []string{"bridge", "wlan-ap"}, Methods: []string{"lldp"}},
		},
		FDB: []FDBEntry{
			{MAC: "02:00:00:00:01:00", Interface: "bridge", Bridge: "bridge", Local: true},
			{MAC: "02:00:00:00:02:01", Interface: "sfp1", Bridge: "bridge", VLAN: 10},   // the leaf itself
			{MAC: "02:00:00:00:05:01", Interface: "sfp1", Bridge: "bridge", VLAN: 10},   // host behind the leaf
			{MAC: "02:00:00:00:06:01", Interface: "ether2", Bridge: "bridge", VLAN: 10}, // two hosts on one port
			{MAC: "02:00:00:00:06:02", Interface: "ether2", Bridge: "bridge", VLAN: 20},
			{MAC: "02:00:00:00:07:01", Interface: "ether3", Bridge: "bridge", VLAN: 10}, // behind the AP
			{MAC: "01:00:5e:00:00:fb", Interface: "ether2", Bridge: "bridge", VLAN: 10}, // multicast
		},
		ARP: []ARPEntry{
			{IP: "10.0.0.50", MAC: "02:00:00:00:05:01", Interface: "vlan10", Complete: true},
			{IP: "10.0.0.60", MAC: "02:00:00:00:08:01", Interface: "vlan10", Complete: true},
			{IP: "10.0.0.61", Interface: "vlan10"},
		},
	}
	leaf := &Observations{
		Source: "leaf-target", Device: DeviceInfo{Name: "leaf"},
		Interfaces: []Interface{
			{Name: "sfp1", MAC: "02:00:00:00:02:01"},
			{Name: "ether7", MAC: "02:00:00:00:02:07"},
		},
		Neighbors: []Neighbor{
			{LocalInterface: "sfp1", Identity: "core", RemoteInterface: "sfp1", MAC: "02:00:00:00:01:01", Methods: []string{"lldp"}},
		},
		FDB: []FDBEntry{
			{MAC: "02:00:00:00:01:01", Interface: "sfp1", Bridge: "br", VLAN: 10},
			{MAC: "02:00:00:00:05:01", Interface: "ether7", Bridge: "br", VLAN: 10},
		},
	}
	return []*Observations{core, leaf}
}

func TestLinks(t *testing.T) {
	links := Links(lab())
	find := func(dev, port string) []Link {
		var out []Link
		for _, l := range links {
			if l.A.Device == dev && l.A.Interface == port {
				out = append(out, l)
			}
		}
		return out
	}

	up := find("core", "sfp1")
	if len(up) != 1 || up[0].Confidence != Confirmed || up[0].B.Device != "leaf" || up[0].B.Interface != "sfp1" || !up[0].B.Managed {
		t.Fatalf("core sfp1 = %+v", up)
	}
	if len(up[0].Evidence) != 3 { // lldp + mndp from core, lldp from leaf
		t.Errorf("evidence = %+v", up[0].Evidence)
	}
	if l := find("leaf", "sfp1"); len(l) != 0 {
		t.Errorf("the confirmed link is listed twice: %+v", l)
	}

	ap := find("core", "ether3")
	if len(ap) != 1 || ap[0].Confidence != Reported || ap[0].B.Device != "ap-1" {
		t.Errorf("core ether3 = %+v", ap)
	}

	host := find("leaf", "ether7")
	if len(host) != 1 || host[0].Confidence != Inferred || host[0].B.MAC != "02:00:00:00:05:01" || host[0].B.Address != "10.0.0.50" {
		t.Errorf("leaf ether7 = %+v", host)
	}

	seg := find("core", "ether2")
	if len(seg) != 1 || seg[0].Kind != LinkSegment || len(seg[0].Hosts) != 2 || len(seg[0].VLANs) != 2 {
		t.Errorf("core ether2 = %+v", seg)
	}

	arp := find("core", "vlan10")
	if len(arp) != 1 || arp[0].Confidence != Assumed || arp[0].B.Address != "10.0.0.60" {
		t.Errorf("core vlan10 = %+v", arp)
	}
	behind := find("ap-1", "")
	if len(behind) != 1 || behind[0].B.MAC != "02:00:00:00:07:01" || behind[0].Confidence != Inferred {
		t.Errorf("host behind the AP = %+v", behind)
	}
	if len(links) != 6 {
		t.Errorf("%d links: %+v", len(links), links)
	}
}

// One end reports the link and the other end's port has the reported MAC,
// but the other end does not report back (for example LLDP rx is off).
func TestLinksConfirmedByPortMAC(t *testing.T) {
	obs := lab()
	obs[1].Neighbors = nil
	links := Links(obs)
	for _, l := range links {
		if l.A.Device == "core" && l.A.Interface == "sfp1" {
			if l.Confidence != Confirmed || l.Evidence[len(l.Evidence)-1].Method != "interface" {
				t.Errorf("link = %+v", l)
			}
			return
		}
	}
	t.Fatal("no core sfp1 link")
}

func TestLinksLAG(t *testing.T) {
	o := &Observations{
		Device:     DeviceInfo{Name: "sw"},
		Interfaces: []Interface{{Name: "bond1", Members: []string{"ether1", "ether2"}}, {Name: "ether1"}, {Name: "ether2"}},
		Neighbors:  []Neighbor{{LocalInterface: "ether1", Identity: "srv", Capabilities: []string{"bridge"}, Methods: []string{"lldp"}}},
		FDB:        []FDBEntry{{MAC: "02:00:00:00:00:10", Interface: "bond1"}},
	}
	links := Links([]*Observations{o})
	if len(links) != 1 || links[0].Confidence != Reported {
		t.Errorf("links = %+v", links)
	}
}

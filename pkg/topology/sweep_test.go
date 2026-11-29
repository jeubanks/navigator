package topology

import (
	"testing"
	"time"
)

// TestBuildSweptHosts merges sweep results with a managed switch: a host
// the switch's FDB already places keeps that link and gains its name, a
// host no switch sees hangs off the gateway with an assumed link, and the
// gateway is the root.
func TestBuildSweptHosts(t *testing.T) {
	sw := &Observations{
		Source: "sw1", Seen: time.Now(),
		Device:     DeviceInfo{Name: "sw1", Role: RoleSwitch, ChassisMAC: "02:00:00:00:01:00"},
		Interfaces: []Interface{{Name: "ether1", Running: true, Bridge: "bridge"}, {Name: "ether2", Running: true, Bridge: "bridge"}},
		Addresses:  []Address{{Address: "192.0.2.2/24", Interface: "bridge"}},
		Neighbors:  []Neighbor{{LocalInterface: "ether1", Identity: "gw", Address: "192.0.2.1", MAC: "02:00:00:00:00:01", Capabilities: []string{"router"}, Methods: []string{"mndp"}}},
		FDB:        []FDBEntry{{MAC: "02:00:00:00:00:10", Interface: "ether2", Dynamic: true}},
		ARP:        []ARPEntry{{IP: "192.0.2.10", MAC: "02:00:00:00:00:10", Interface: "bridge", Complete: true}},
	}
	hosts := []SweptHost{
		{Address: "192.0.2.1", MAC: "02:00:00:00:00:01", Name: "gw", Role: RoleRouter, Vendor: "MikroTik", Platform: "routeros", Methods: []string{"mndp", "tcp"}},
		{Address: "192.0.2.10", MAC: "02:00:00:00:00:10", Name: "web-1", Role: RoleHost, OS: "Linux", Methods: []string{"arp", "tcp"}, Via: "192.0.2.1"},
		{Address: "192.0.2.12", Name: "nas", Methods: []string{"tcp"}, Detail: "web server: lighttpd", Via: "192.0.2.1"},
		{Address: "192.0.2.2", Name: "sw1", Methods: []string{"tcp"}, Via: "192.0.2.1"},
	}
	s := Build([]*Observations{sw}, BuildOptions{Network: "lab", Hosts: hosts, Gateway: "192.0.2.1"})
	if s.Root != "gw" {
		t.Errorf("root = %q", s.Root)
	}
	web, ok := s.Find("192.0.2.10")
	if !ok || web.Name != "web-1" || web.OS != "Linux" || web.Managed {
		t.Errorf("web-1 = %+v", web)
	}
	nas, ok := s.Find("nas")
	if !ok || len(nas.Evidence) != 1 || nas.Evidence[0].Source != "sweep" || nas.Evidence[0].Detail != "web server: lighttpd" {
		t.Errorf("nas = %+v", nas)
	}
	var webLink, nasLink, swLinks int
	for _, l := range s.Links {
		switch {
		case l.B.Device == web.ID || l.A.Device == web.ID:
			webLink++
			if l.Confidence != Inferred {
				t.Errorf("web-1 link = %+v, want the FDB link", l)
			}
		case l.B.Device == nas.ID:
			nasLink++
			if l.A.Device != "gw" || l.Confidence != Assumed {
				t.Errorf("nas link = %+v", l)
			}
		case l.A.Device == "sw1" || l.B.Device == "sw1":
			swLinks++
		}
	}
	if webLink != 1 || nasLink != 1 || swLinks != 1 {
		t.Errorf("links: web %d, nas %d, sw1 %d\n%+v", webLink, nasLink, swLinks, s.Links)
	}
	if d, _ := s.Find("sw1"); !d.Managed || len(s.Devices) != 4 {
		t.Errorf("sw1 = %+v", d)
	}
	if gw, _ := s.Find("gw"); gw.Platform != "routeros" || gw.Role != RoleRouter {
		t.Errorf("gw = %+v", gw)
	}
}

package render

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jeubanks/navigator/pkg/topology"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// site is a small reference network: a router (unmanaged, the default
// gateway), a core switch and a leaf switch that hear each other, a LAG
// from the leaf to a Linux server with lldpd, a Linux host without lldpd
// on a leaf edge port, an access point with a client behind it, an
// unmanaged segment and a host known only from ARP.
func site() []*topology.Observations {
	seen := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	core := &topology.Observations{
		Source: "core", Seen: seen,
		Device: topology.DeviceInfo{Name: "core", Role: topology.RoleSwitch, Vendor: "MikroTik", Model: "CRS326-24G-2S+", OS: "RouterOS", Version: "7.16", ChassisMAC: "02:00:00:00:01:00"},
		Interfaces: []topology.Interface{
			{Name: "ether1", MAC: "02:00:00:00:01:01"}, {Name: "ether2", MAC: "02:00:00:00:01:02"},
			{Name: "ether3", MAC: "02:00:00:00:01:03"}, {Name: "sfp1", MAC: "02:00:00:00:01:04"},
			{Name: "vlan10", Type: "vlan", Parent: "bridge"},
		},
		Addresses: []topology.Address{{Address: "10.0.10.2/24", Interface: "vlan10"}},
		Neighbors: []topology.Neighbor{
			{LocalInterface: "ether1", Identity: "gw", RemoteInterface: "BR1/ether2", Address: "10.0.10.1", MAC: "02:00:00:00:00:01", Platform: "MikroTik", Board: "RB5009UG+S+", Version: "7.16 (stable)", Capabilities: []string{"bridge", "router"}, Methods: []string{"lldp", "mndp"}},
			{LocalInterface: "vlan10", Identity: "gw", Address: "10.0.10.1", Platform: "MikroTik", Methods: []string{"mndp"}},
			{LocalInterface: "sfp1", Identity: "leaf", RemoteInterface: "sfp1", MAC: "02:00:00:00:02:04", Methods: []string{"lldp"}},
			{LocalInterface: "ether3", Identity: "ap-lobby", RemoteInterface: "eth0", Address: "10.0.10.41", MAC: "02:00:00:00:09:01", Platform: "Ruckus", Capabilities: []string{"bridge", "wlan-ap"}, Methods: []string{"lldp"}},
		},
		FDB: []topology.FDBEntry{
			{MAC: "02:00:00:00:06:01", Interface: "ether2", Bridge: "bridge", VLAN: 10},
			{MAC: "02:00:00:00:06:02", Interface: "ether2", Bridge: "bridge", VLAN: 10},
			{MAC: "02:00:00:00:06:03", Interface: "ether2", Bridge: "bridge", VLAN: 20},
			{MAC: "02:00:00:00:07:01", Interface: "ether3", Bridge: "bridge", VLAN: 10},
			{MAC: "02:00:00:00:03:01", Interface: "sfp1", Bridge: "bridge", VLAN: 10},
		},
		ARP: []topology.ARPEntry{
			{IP: "10.0.10.60", MAC: "02:00:00:00:06:01", Interface: "vlan10", Complete: true},
			{IP: "10.0.10.77", MAC: "02:00:00:00:08:01", Interface: "vlan10", Complete: true},
		},
		Routes: []topology.Route{{Destination: "0.0.0.0/0", Gateway: "10.0.10.1", Active: true}},
	}
	leaf := &topology.Observations{
		Source: "leaf", Seen: seen,
		Device: topology.DeviceInfo{Name: "leaf", Role: topology.RoleSwitch, Model: "CRS309-1G-8S+", OS: "RouterOS", Version: "7.15", ChassisMAC: "02:00:00:00:02:00"},
		Interfaces: []topology.Interface{
			{Name: "sfp1", MAC: "02:00:00:00:02:04"}, {Name: "sfp2"}, {Name: "sfp3"}, {Name: "sfp4"},
			{Name: "bond-srv1", Type: "bond", Members: []string{"sfp2", "sfp3"}},
		},
		Neighbors: []topology.Neighbor{
			{LocalInterface: "sfp1", Identity: "core", RemoteInterface: "sfp1", MAC: "02:00:00:00:01:04", Methods: []string{"lldp"}},
			{LocalInterface: "sfp2", Identity: "srv1", RemoteInterface: "eno1", Methods: []string{"lldp"}},
			{LocalInterface: "sfp3", Identity: "srv1", RemoteInterface: "eno2", Methods: []string{"lldp"}},
		},
		FDB: []topology.FDBEntry{{MAC: "02:00:00:00:03:01", Interface: "sfp4", Bridge: "bridge", VLAN: 10}},
	}
	srv := &topology.Observations{
		Source: "srv1", Seen: seen,
		Device: topology.DeviceInfo{Name: "srv1", Role: topology.RoleHost, OS: "Debian GNU/Linux", Version: "12"},
		Interfaces: []topology.Interface{
			{Name: "eno1", MAC: "02:00:00:00:04:01"}, {Name: "eno2", MAC: "02:00:00:00:04:01"},
			{Name: "bond0", Type: "bond", MAC: "02:00:00:00:04:01", Members: []string{"eno1", "eno2"}},
		},
		Addresses: []topology.Address{{Address: "10.0.10.20/24", Interface: "bond0"}},
		Neighbors: []topology.Neighbor{
			{LocalInterface: "eno1", Identity: "leaf", RemoteInterface: "sfp2", Methods: []string{"lldp"}},
			{LocalInterface: "eno2", Identity: "leaf", RemoteInterface: "sfp3", Methods: []string{"lldp"}},
		},
	}
	host := &topology.Observations{
		Source: "linux-test", Seen: seen,
		Device:     topology.DeviceInfo{Name: "linux-test", Role: topology.RoleHost, OS: "Rocky Linux", Version: "10.3"},
		Interfaces: []topology.Interface{{Name: "ens18", MAC: "02:00:00:00:03:01"}},
		Addresses:  []topology.Address{{Address: "10.0.10.87/24", Interface: "ens18"}},
		ARP:        []topology.ARPEntry{{IP: "10.0.10.1", MAC: "02:00:00:00:00:01", Interface: "ens18", Complete: true}},
		Routes:     []topology.Route{{Destination: "0.0.0.0/0", Gateway: "10.0.10.1", Active: true}},
	}
	return []*topology.Observations{core, leaf, srv, host}
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./pkg/topology/render -update)", err)
	}
	// A Windows checkout may turn LF into CRLF.
	want = bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs (run with -update to accept):\n--- got\n%s\n--- want\n%s", name, got, want)
	}
}

func TestRender(t *testing.T) {
	s := topology.Build(site(), topology.BuildOptions{Network: "site-a"})
	for _, tc := range []struct {
		name string
		fn   func(*bytes.Buffer) error
	}{
		{"text.golden", func(b *bytes.Buffer) error { return Text(b, s, Options{}) }},
		{"text-hosts-ascii.golden", func(b *bytes.Buffer) error { return Text(b, s, Options{Hosts: true, ASCII: true}) }},
		{"dot.golden", func(b *bytes.Buffer) error { return DOT(b, s) }},
		{"mermaid.golden", func(b *bytes.Buffer) error { return Mermaid(b, s, Options{}) }},
		{"mermaid-hosts.golden", func(b *bytes.Buffer) error { return Mermaid(b, s, Options{Hosts: true}) }},
		{"csv.golden", func(b *bytes.Buffer) error { return CSV(b, s) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b bytes.Buffer
			if err := tc.fn(&b); err != nil {
				t.Fatal(err)
			}
			golden(t, tc.name, b.Bytes())
		})
	}
}

func TestSiteTopology(t *testing.T) {
	s := topology.Build(site(), topology.BuildOptions{})
	if s.Root != "gw" {
		t.Errorf("root = %q", s.Root)
	}
	rows := LinkRows(s)
	want := map[string]string{
		"core ether1 gw":               "reported",
		"core sfp1 leaf":               "confirmed",
		"leaf bond-srv1 srv1":          "confirmed",
		"leaf sfp4 linux-test":         "inferred",
		"core ether3 ap-lobby":         "reported",
		"ap-lobby - 02:00:00:00:07:01": "inferred",
		"core vlan10 10.0.10.77":       "assumed",
	}
	got := map[string]string{}
	for _, r := range rows {
		got[strings.Join(r[:3], " ")] = r[5]
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q (rows %v)", k, got[k], v, rows)
		}
	}
	if len(rows) != len(want)+1 { // plus the segment
		t.Errorf("%d rows: %v", len(rows), rows)
	}
}

func TestMermaidEscapes(t *testing.T) {
	s := &topology.Snapshot{Devices: []topology.Device{{ID: "a", Name: `sw "1" <core>`, Role: topology.RoleSwitch, Managed: true}}}
	var b bytes.Buffer
	if err := Mermaid(&b, s, Options{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `n_a["sw #quot;1#quot; #lt;core#gt;"]`) {
		t.Errorf("mermaid = %s", b.String())
	}
}

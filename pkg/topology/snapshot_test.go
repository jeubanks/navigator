package topology

import (
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func linkBetween(s *Snapshot, a, b string) []Link {
	var out []Link
	for _, l := range s.Links {
		if l.A.Device == a && l.B.Device == b || l.A.Device == b && l.B.Device == a {
			out = append(out, l)
		}
	}
	return out
}

func TestBuildLab(t *testing.T) {
	s := Build(lab(), BuildOptions{Network: "lab"})
	if s.Schema != Schema || s.Network != "lab" {
		t.Errorf("header = %+v", s)
	}
	core, ok := s.Device("core")
	if !ok || !core.Managed || !slices.Equal(core.Targets, []string{"core"}) || !slices.Contains(core.Addresses, "10.0.0.1") {
		t.Errorf("core = %+v", core)
	}
	// The leaf is read through target "leaf-target"; its ID is the target.
	if d, ok := s.Find("leaf"); !ok || d.ID != "leaf-target" {
		t.Errorf("leaf = %+v", d)
	}
	if l := linkBetween(s, "core", "leaf-target"); len(l) != 1 || l[0].Confidence != Confirmed {
		t.Errorf("core-leaf = %+v", l)
	}
	ap, ok := s.Find("ap-1")
	if !ok || ap.Role != RoleAP || ap.Managed {
		t.Errorf("ap = %+v", ap)
	}
	host, ok := s.Find("02:00:00:00:05:01")
	if !ok || host.Name != "10.0.0.50" || !slices.Equal(host.Addresses, []string{"10.0.0.50"}) {
		t.Errorf("host = %+v", host)
	}
	if l := linkBetween(s, "leaf-target", host.ID); len(l) != 1 || l[0].A.Interface != "ether7" || l[0].Confidence != Inferred {
		t.Errorf("leaf-host = %+v", l)
	}
	var seg Device
	for _, d := range s.Devices {
		if d.Role == RoleSegment {
			seg = d
		}
	}
	if seg.Hosts != 2 || seg.ID != "segment-core-ether2" {
		t.Errorf("segment = %+v", seg)
	}
	// No default route: the managed device with most links is the root.
	if s.Root != "core" {
		t.Errorf("root = %q", s.Root)
	}
	if _, ok := s.Find("02:00:00:00:07:01"); ok {
		// Learned on core ether3, where the AP is: behind a neighbour
		// nav does not read, so it hangs off the AP.
		l := linkBetween(s, "ap-1", "mac-020000000701")
		if len(l) != 1 || l[0].A.Interface != "" {
			t.Errorf("host behind the AP = %+v", l)
		}
	} else {
		t.Error("host behind the AP is missing")
	}
}

// One switch read over SSH and SNMP is one device with both targets, and
// its neighbour is listed once.
func TestBuildMergesSameDevice(t *testing.T) {
	a := &Observations{Source: "sw", Device: DeviceInfo{Name: "Switch1", Serial: "ABC", Model: "CRS328"},
		Neighbors: []Neighbor{{LocalInterface: "ether1", Identity: "gw", Methods: []string{"lldp", "mndp"}, Capabilities: []string{"router"}}}}
	b := &Observations{Source: "sw-snmp", Device: DeviceInfo{Name: "Switch1", Serial: "ABC", Version: "7.16"},
		Neighbors: []Neighbor{{LocalInterface: "ether1", Identity: "gw", Address: "10.0.0.1", Methods: []string{"lldp"}}}}
	s := Build([]*Observations{a, b}, BuildOptions{})
	d, ok := s.Device("sw")
	if !ok || !slices.Equal(d.Targets, []string{"sw", "sw-snmp"}) || d.Model != "CRS328" || d.Version != "7.16" {
		t.Fatalf("device = %+v (devices %+v)", d, s.Devices)
	}
	l := linkBetween(s, "sw", "gw")
	if len(l) != 1 || len(l[0].Evidence) != 2 {
		t.Errorf("links = %+v", s.Links)
	}
	gw, _ := s.Device("gw")
	if gw.Role != RoleRouter || !slices.Equal(gw.Addresses, []string{"10.0.0.1"}) {
		t.Errorf("gw = %+v", gw)
	}
}

// A neighbour heard on a VLAN interface as well as on a port is drawn
// once, on the port; the default gateway becomes the root and a router.
func TestBuildFoldsLogicalLinksAndPicksGateway(t *testing.T) {
	o := &Observations{
		Source: "sw", Device: DeviceInfo{Name: "sw"},
		Interfaces: []Interface{{Name: "ether1"}, {Name: "vlan10", Type: "vlan"}, {Name: "vlan20", Type: "vlan"}},
		Neighbors: []Neighbor{
			{LocalInterface: "ether1", Identity: "gw", RemoteInterface: "BR1/ether3", Platform: "MikroTik", Capabilities: []string{"bridge", "router"}, Methods: []string{"lldp"}},
			{LocalInterface: "vlan10", Identity: "gw", Address: "10.0.10.1", Platform: "MikroTik", Methods: []string{"mndp"}},
			{LocalInterface: "vlan20", Identity: "gw", Address: "10.0.20.1", Platform: "MikroTik", Methods: []string{"mndp"}},
			{LocalInterface: "vlan10", Identity: "other", Address: "10.0.10.9", Methods: []string{"mndp"}},
			{LocalInterface: "vlan20", Identity: "other", Address: "10.0.20.9", Methods: []string{"mndp"}},
		},
		Routes: []Route{{Destination: "0.0.0.0/0", Gateway: "10.0.10.1", Active: true}},
	}
	s := Build([]*Observations{o}, BuildOptions{})
	gw := linkBetween(s, "sw", "gw")
	if len(gw) != 1 || gw[0].Kind != LinkPhysical || gw[0].B.Interface != "ether3" {
		t.Errorf("gw links = %+v", gw)
	}
	if other := linkBetween(s, "sw", "other"); len(other) != 1 || other[0].Kind != LinkLogical || len(other[0].Evidence) != 2 {
		t.Errorf("other links = %+v", other)
	}
	if d, _ := s.Device("gw"); s.Root != "gw" || d.Role != RoleRouter || !slices.Equal(d.Addresses, []string{"10.0.10.1", "10.0.20.1"}) {
		t.Errorf("root = %q, gw = %+v", s.Root, d)
	}
	if s2 := Build([]*Observations{o}, BuildOptions{Root: "10.0.10.9"}); s2.Root != "other" {
		t.Errorf("--root by address = %q", s2.Root)
	}
}

// A host's MAC learned on edge ports of two switches (an unmanaged switch
// hangs between them) is placed on the port with fewer MACs.
func TestLinksPlaceHostOnNearestPort(t *testing.T) {
	a := &Observations{Source: "a", Device: DeviceInfo{Name: "a"}, FDB: []FDBEntry{
		{MAC: "02:00:00:00:00:01", Interface: "ether5"},
		{MAC: "02:00:00:00:00:02", Interface: "ether5"},
		{MAC: "02:00:00:00:00:03", Interface: "ether5"},
	}}
	b := &Observations{Source: "b", Device: DeviceInfo{Name: "b"}, FDB: []FDBEntry{
		{MAC: "02:00:00:00:00:01", Interface: "ether2"},
	}}
	var onB, seg int
	for _, l := range Links([]*Observations{a, b}) {
		switch {
		case l.A.Device == "b" && l.B.MAC == "02:00:00:00:00:01":
			onB++
		case l.Kind == LinkSegment:
			seg++
			if len(l.Hosts) != 2 {
				t.Errorf("segment = %+v", l)
			}
		default:
			t.Errorf("unexpected %+v", l)
		}
	}
	if onB != 1 || seg != 1 {
		t.Errorf("onB=%d seg=%d", onB, seg)
	}
}

// A LAG whose members each hear the peer is one LAG link.
func TestBuildFoldsLAGMembers(t *testing.T) {
	sw := &Observations{
		Source: "sw", Device: DeviceInfo{Name: "sw"},
		Interfaces: []Interface{{Name: "ether1"}, {Name: "ether2"}, {Name: "bond1", Type: "bond", Members: []string{"ether1", "ether2"}}},
		Neighbors: []Neighbor{
			{LocalInterface: "ether1", Identity: "srv", RemoteInterface: "eno1", Methods: []string{"lldp"}},
			{LocalInterface: "ether2", Identity: "srv", RemoteInterface: "eno2", Methods: []string{"lldp"}},
		},
	}
	srv := &Observations{
		Source: "srv", Device: DeviceInfo{Name: "srv", Role: RoleHost},
		Interfaces: []Interface{{Name: "eno1"}, {Name: "eno2"}, {Name: "bond0", Type: "bond", Members: []string{"eno1", "eno2"}}},
		Neighbors: []Neighbor{
			{LocalInterface: "eno1", Identity: "sw", RemoteInterface: "ether1", Methods: []string{"lldp"}},
			{LocalInterface: "eno2", Identity: "sw", RemoteInterface: "ether2", Methods: []string{"lldp"}},
		},
	}
	s := Build([]*Observations{sw, srv}, BuildOptions{})
	if len(s.Links) != 1 {
		t.Fatalf("links = %+v", s.Links)
	}
	l := s.Links[0]
	if l.Kind != LinkLAG || l.Confidence != Confirmed || l.A.Interface != "bond1" || l.B.Interface != "bond0" ||
		!slices.Equal(l.Members, []LinkMember{{A: "ether1", B: "eno1"}, {A: "ether2", B: "eno2"}}) {
		t.Errorf("lag = %+v", l)
	}
}

func TestStoreRoundTrip(t *testing.T) {
	t.Setenv("NAVIGATOR_STATE_DIR", t.TempDir())
	if _, err := Latest("lab"); err == nil {
		t.Fatal("Latest with no snapshots succeeded")
	}
	s := Build(lab(), BuildOptions{Network: "Lab A"})
	s.FinishedAt = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	path, err := Save(s)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(filepath.Dir(path)) != "lab-a" || filepath.Base(path) != "20261128T120000Z.json" {
		t.Errorf("path = %s", path)
	}
	s.FinishedAt = s.FinishedAt.Add(time.Hour)
	if _, err := Save(s); err != nil {
		t.Fatal(err)
	}
	latest, err := Latest("Lab A")
	if err != nil || filepath.Base(latest) != "20261128T130000Z.json" {
		t.Fatalf("latest = %s, %v", latest, err)
	}
	got, err := Load(latest)
	if err != nil || len(got.Devices) != len(s.Devices) || len(got.Links) != len(s.Links) || got.Root != s.Root {
		t.Errorf("load = %+v, %v", got, err)
	}
}

func TestCompareInterfaces(t *testing.T) {
	names := []string{"ether10", "ether2", "sfp-sfpplus1", "ether1", "Gi1/0/10", "Gi1/0/2"}
	slices.SortFunc(names, compareInterfaces)
	want := []string{"Gi1/0/2", "Gi1/0/10", "ether1", "ether2", "ether10", "sfp-sfpplus1"}
	if !slices.Equal(names, want) {
		t.Errorf("sorted = %v", names)
	}
}

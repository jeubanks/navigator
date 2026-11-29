package mikrotik

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/topology"
)

const crs328 = "testdata/crs328"

func fixedModule() *Module {
	return &Module{now: func() time.Time { return time.Date(2026, 11, 28, 3, 35, 0, 0, time.UTC) }}
}

func TestInfo(t *testing.T) {
	m := New()
	if !m.Info().Supports(inventory.Target{Kind: inventory.KindSwitch, Platform: "routeros"}) {
		t.Error("should support routeros switches")
	}
	if m.Info().Supports(inventory.Target{Kind: inventory.KindSwitch}) {
		t.Error("should not claim switches with no platform")
	}
	caps := module.Capabilities(m)
	for _, c := range []string{"discover", "collect", "check", "map"} {
		if !slices.Contains(caps, c) {
			t.Errorf("capabilities %v lack %s", caps, c)
		}
	}
}

// TestCollectOverSSH replays switch1 (a CRS328-24P-4S+ on RouterOS 7.24.2)
// through the in-process SSH server.
func TestCollectOverSSH(t *testing.T) {
	env, seen := sshEnv(t)
	f, err := fixedModule().Collect(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	d := f.Data
	want := map[string]any{
		"identity": "Switch1", "version": "7.24.2", "channel": "stable", "board": "CRS328-24P-4S+",
		"model": "CRS328-24P-4S+", "serial": "SCRUBBED0001", "role": "switch", "via": "ssh",
	}
	for k, v := range want {
		if d[k] != v {
			t.Errorf("%s = %v, want %v", k, d[k], v)
		}
	}
	// :serialize writes uptime as a time since the epoch (1970-03-17 ...),
	// and switch1 had been up 75 days when recorded.
	if u, _ := d["uptime_seconds"].(float64); u < 75*86400 || u >= 76*86400 {
		t.Errorf("uptime_seconds = %v", d["uptime_seconds"])
	}
	if u, ok := d["unavailable"]; ok {
		t.Errorf("unavailable = %v", u)
	}
	// Every command is a read-only print, get or "monitor ... once".
	for _, c := range *seen {
		monitor := strings.Contains(c, " monitor ") && strings.HasSuffix(c, " once as-value]]")
		if !strings.HasPrefix(c, ":put [:serialize to=json [/") || (!strings.Contains(c, " print ") && !strings.HasSuffix(c, " get]]") && !monitor) {
			t.Errorf("command is not a print or get: %q", c)
		}
	}
	// The identity probe doubles as the identity read.
	n := 0
	for _, c := range *seen {
		if c == jsonCommand(pIdentity) {
			n++
		}
	}
	if n != 1 {
		t.Errorf("identity read %d times", n)
	}
}

func TestParseCRS328(t *testing.T) {
	d := parse(&snapshot{data: loadFixture(t, crs328), ethMonitor: loadMonitor(t, crs328)})
	if d.CPU.Count != 1 || d.CPU.FrequencyMHz != 800 || d.Memory.TotalBytes != 536870912 {
		t.Errorf("resources = %+v %+v", d.CPU, d.Memory)
	}
	if d.Firmware == nil || d.Firmware.Current != "7.24.2" || d.Firmware.Upgrade != "7.24.2" {
		t.Errorf("firmware = %+v", d.Firmware)
	}
	if len(d.Interfaces) != 32 {
		t.Errorf("%d interfaces", len(d.Interfaces))
	}
	ether1 := d.Interfaces[slices.IndexFunc(d.Interfaces, func(i ifaceFact) bool { return i.Name == "ether1" })]
	if !ether1.Running || ether1.RxPackets == 0 || ether1.LinkDowns != 3 || ether1.Comment != "Router" || ether1.AutoNegotiation == nil || !*ether1.AutoNegotiation {
		t.Errorf("ether1 = %+v", ether1)
	}
	lan := d.Interfaces[slices.IndexFunc(d.Interfaces, func(i ifaceFact) bool { return i.Name == "LAN_VLAN" })]
	if lan.Parent != "BR1" || lan.VLANID != 10 {
		t.Errorf("LAN_VLAN = %+v", lan)
	}
	if len(d.Bridges) != 1 || !d.Bridges[0].VLANFiltering || len(d.BridgePorts) != 29 {
		t.Errorf("bridges = %+v, %d ports", d.Bridges, len(d.BridgePorts))
	}
	// The disabled MGMT address is left out.
	if len(d.Addresses) != 1 || d.Addresses[0].Address != "10.0.10.2/24" {
		t.Errorf("addresses = %+v", d.Addresses)
	}
	if !slices.Equal(d.DefaultGateways, []string{"10.0.10.1"}) {
		t.Errorf("default gateways = %v", d.DefaultGateways)
	}
	conn := d.Routes[slices.IndexFunc(d.Routes, func(r topology.Route) bool { return r.Connected })]
	if conn.Destination != "10.0.10.0/24" || conn.Interface != "LAN_VLAN" {
		t.Errorf("connected route = %+v", conn)
	}
	if d.Discovery == nil || d.Discovery.InterfaceList != "!dynamic" || !slices.Equal(d.Discovery.Protocols, []string{"cdp", "lldp", "mndp"}) {
		t.Errorf("discovery = %+v", d.Discovery)
	}
	if len(d.Health) != 11 {
		t.Errorf("health = %+v", d.Health)
	}
	if len(d.ARP) != 6 || !d.ARP[0].Complete {
		t.Errorf("arp = %+v", d.ARP)
	}

	// MNDP and CDP entries on the VLAN interfaces fold into the LLDP
	// entries on the physical ports.
	if len(d.Neighbors) != 6 {
		t.Fatalf("neighbors = %+v", d.Neighbors)
	}
	byID := map[string]topology.Neighbor{}
	for _, n := range d.Neighbors {
		byID[n.Identity] = n
	}
	rb := byID["rb4011"]
	if rb.LocalInterface != "ether1" || rb.RemoteInterface != "ether1" || rb.Address != "10.0.10.1" || !slices.Equal(rb.Methods, []string{"cdp", "lldp", "mndp"}) {
		t.Errorf("rb4011 = %+v", rb)
	}
	if g := byID["Garage"]; g.LocalInterface != "sfp-sfpplus2" || g.RemoteInterface != "sfp-sfpplus1" || g.Address != "10.0.10.4" {
		t.Errorf("Garage = %+v", g)
	}
	if ap := byID["Ruckus-AP1"]; ap.RemoteInterface != "eth0" || !slices.Contains(ap.Capabilities, "wlan-ap") {
		t.Errorf("Ruckus-AP1 = %+v", ap)
	}

	// VLAN 10 is tagged on the uplinks and untagged on the access ports.
	var v10 []topology.VLAN
	for _, v := range d.VLANs {
		if v.ID == 10 {
			v10 = append(v10, v)
		}
	}
	if len(v10) != 2 || !slices.Contains(v10[0].Tagged, "sfp-sfpplus1") || !slices.Contains(v10[1].Untagged, "ether2") {
		t.Errorf("vlan 10 = %+v", v10)
	}
	if len(d.FDB) != 109 {
		t.Errorf("%d bridge hosts", len(d.FDB))
	}
}

func TestLinksCRS328(t *testing.T) {
	d := parse(&snapshot{data: loadFixture(t, crs328), ethMonitor: loadMonitor(t, crs328)})
	links := topology.Links([]*topology.Observations{d.observations("switch1", time.Time{})})
	count := map[topology.Confidence]int{}
	behind := 0
	var seg *topology.Link
	for i, l := range links {
		if l.A.Interface == "" && l.Confidence == topology.Inferred {
			behind++ // learned on an uplink to a neighbour nav does not read
			continue
		}
		count[l.Confidence]++
		if l.Kind == topology.LinkSegment {
			seg = &links[i]
		}
		if l.A.Interface == "ether1" && l.Confidence == topology.Inferred {
			t.Errorf("FDB link on the router uplink: %+v", l)
		}
	}
	// Six neighbours, nine edge ports from the FDB, 44 hosts behind the
	// neighbours (two of them also in ARP) and one host only in ARP.
	if count[topology.Reported] != 6 || count[topology.Inferred] != 9 || behind != 44 || count[topology.Assumed] != 1 || count[topology.Confirmed] != 0 {
		t.Errorf("confidence counts = %v, %d behind neighbours", count, behind)
	}
	if seg == nil || seg.A.Interface != "ether2" || len(seg.Hosts) != 2 {
		t.Errorf("segment = %+v", seg)
	}
}

func TestCheckCRS328(t *testing.T) {
	env, _ := sshEnv(t)
	checks, err := fixedModule().Check(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]module.Status{}
	for _, c := range checks {
		if c.Module != "mikrotik" || c.Target != "switch1" {
			t.Errorf("check %s has module %q target %q", c.ID, c.Module, c.Target)
		}
		got[c.ID] = c.Status
	}
	want := map[string]module.Status{
		"mikrotik.cpu":              module.StatusPass,
		"mikrotik.memory":           module.StatusPass,
		"mikrotik.storage":          module.StatusWarn, // 1 MiB of 16 MiB flash free
		"mikrotik.health":           module.StatusPass,
		"mikrotik.firmware":         module.StatusPass,
		"mikrotik.interface-errors": module.StatusPass,
		"mikrotik.discovery-on-wan": module.StatusPass,
		"mikrotik.loop":             module.StatusPass,
	}
	for id, s := range want {
		if got[id] != s {
			t.Errorf("%s = %s, want %s", id, got[id], s)
		}
	}
}

func TestMapAndDiscover(t *testing.T) {
	env, _ := sshEnv(t)
	obs, err := fixedModule().Map(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if obs.Source != "switch1" || obs.Device.Name != "Switch1" || obs.Device.Vendor != "MikroTik" || obs.Device.ChassisMAC == "" {
		t.Errorf("device = %+v", obs.Device)
	}
	if len(obs.Interfaces) != 32 || len(obs.FDB) != 109 || len(obs.Neighbors) != 6 {
		t.Errorf("observations: %d interfaces, %d fdb, %d neighbors", len(obs.Interfaces), len(obs.FDB), len(obs.Neighbors))
	}
	// Rate and duplex from "ethernet monitor once"; BR1 runs no STP.
	ifs := map[string]topology.Interface{}
	for _, i := range obs.Interfaces {
		ifs[i.Name] = i
	}
	for name, want := range map[string]string{"ether1": "1G full tagged off", "ether7": "10M full untagged off", "sfp-sfpplus1": "10G full tagged off"} {
		i := ifs[name]
		if got := fmt.Sprintf("%s %s %s %s", topology.FormatSpeed(i.Speed), i.Duplex, i.FrameTypes, i.STPState); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if i := ifs["ether6"]; i.Speed != 0 || i.Duplex != "" {
		t.Errorf("ether6 is down but has %+v", i)
	}
	env2, _ := sshEnv(t)
	targets, err := fixedModule().Discover(context.Background(), env2)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tg := range targets {
		names = append(names, tg.Name+"="+tg.Address)
	}
	if !slices.Equal(names, []string{"rb4011=10.0.10.1", "Switch2=10.0.10.3", "Garage=10.0.10.4"}) {
		t.Errorf("discovered %v", names)
	}
}

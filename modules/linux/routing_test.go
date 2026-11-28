package linux

import (
	"testing"

	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/netcheck"
)

// BIRD 2 output, written from its documented "show protocols all" and
// "show ospf neighbors" formats.
const birdProtocols = `BIRD 2.15.1 ready.
Name       Proto      Table      State  Since         Info
device1    Device     ---        up     2026-11-20
kernel1    Kernel     master4    up     2026-11-20
upstream   BGP        ---        up     2026-11-20    Established
  Description:    transit
  BGP state:          Established
    Neighbor address: 203.0.113.1
    Neighbor AS:      64496
    Local AS:         64511
    Neighbor ID:      203.0.113.1
  Channel ipv4
    State:          UP
    Routes:         812 imported, 0 filtered, 4 exported, 812 preferred
backup     BGP        ---        start  2026-11-27    Active        Socket: Connection refused
  BGP state:          Active
    Neighbor address: 203.0.113.9
    Neighbor AS:      64497
    Local AS:         64511
core       OSPF       master4    up     2026-11-20    Running
`

const birdNeighbors = `BIRD 2.15.1 ready.
core:
Router ID   	Pri	     State     	DTime	Interface  Router IP
10.0.0.2    	  1	Full/DR     	38.123	eth1       10.0.12.2
10.0.0.3    	  1	2-Way/Other 	31.002	eth1       10.0.12.3
`

func TestParseBird(t *testing.T) {
	peers, ospf := parseBirdProtocols(birdProtocols)
	if len(peers) != 2 || len(ospf) != 1 || ospf[0].Name != "core" {
		t.Fatalf("peers = %+v, ospf = %+v", peers, ospf)
	}
	up := peers[0]
	if !up.Established || up.RemoteAddress != "203.0.113.1" || up.RemoteAS != 64496 || up.LocalAS != 64511 || *up.PrefixesReceived != 812 || *up.PrefixesSent != 4 || up.Description != "transit" {
		t.Errorf("upstream = %+v", up)
	}
	if b := peers[1]; b.Established || b.State != "active" {
		t.Errorf("backup = %+v", b)
	}
	nbrs := parseBirdOSPFNbrs(birdNeighbors)
	if len(nbrs) != 2 || nbrs[0].State != "full" || nbrs[0].Role != "dr" || nbrs[1].State != "2-way" || nbrs[1].Role != "drother" || nbrs[1].Instance != "core" {
		t.Errorf("neighbors = %+v", nbrs)
	}
	if s := netcheck.BGP("linux.bgp", peers).Status; s != module.StatusFail {
		t.Errorf("bgp check = %s", s)
	}
}

func TestParseProcBondingActiveBackup(t *testing.T) {
	lags := parseProcBonding(`==> /proc/net/bonding/bond1
Ethernet Channel Bonding Driver: v6.12.0

Bonding Mode: fault-tolerance (active-backup)
Primary Slave: None
Currently Active Slave: eth1
MII Status: up

Slave Interface: eth0
MII Status: up
Link Failure Count: 0

Slave Interface: eth1
MII Status: up
Link Failure Count: 2
`)
	if len(lags) != 1 || lags[0].Name != "bond1" || lags[0].Mode != "active-backup" || len(lags[0].Members) != 2 {
		t.Fatalf("lags = %+v", lags)
	}
	m := lags[0].Members
	if *m[0].Aggregated || !*m[1].Aggregated || m[1].LinkFailures != 2 {
		t.Errorf("members = %+v", m)
	}
	if s := netcheck.LAGs("linux.bonds", lags).Status; s != module.StatusPass {
		t.Errorf("check = %s", s)
	}
	if parseProcBonding("") != nil {
		t.Error("empty output should give no bonds")
	}
}

func TestParseVRFs(t *testing.T) {
	ts, err := parseVRFs(`[{},{}]`)
	if err != nil || len(ts) != 0 {
		t.Errorf("no vrfs = %v %v", ts, err)
	}
	ts, err = parseVRFs(`[{"ifindex":9,"ifname":"blue","flags":["UP"],"mtu":65575,"linkinfo":{"info_kind":"vrf","info_data":{"table":10}}}]`)
	if err != nil || len(ts) != 1 || ts[0].VRF != "blue" || ts[0].Name != "10" {
		t.Errorf("vrfs = %+v %v", ts, err)
	}
}

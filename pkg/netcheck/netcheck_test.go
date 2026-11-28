package netcheck

import (
	"testing"

	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/topology"
)

func ptr[T any](v T) *T { return &v }

func TestBGP(t *testing.T) {
	if s := BGP("x.bgp", nil).Status; s != module.StatusSkip {
		t.Errorf("no peers = %s", s)
	}
	peers := []topology.BGPPeer{
		{RemoteAddress: "10.0.0.1", Established: true, State: "established"},
		{Name: "isp", RemoteAddress: "192.0.2.1", State: "active"},
		{RemoteAddress: "10.0.0.9", Disabled: true},
	}
	r := BGP("x.bgp", peers)
	if r.Status != module.StatusFail || r.Message != "1 of 2 BGP sessions down: isp (192.0.2.1) active" {
		t.Errorf("r = %+v", r)
	}
	if r := BGP("x.bgp", peers[:1]); r.Status != module.StatusPass {
		t.Errorf("r = %+v", r)
	}
}

func TestOSPF(t *testing.T) {
	if s := OSPF("x.ospf", nil).Status; s != module.StatusSkip {
		t.Errorf("nil = %s", s)
	}
	o := &topology.OSPF{
		Instances:  []topology.OSPFInstance{{Name: "default"}},
		Interfaces: []topology.OSPFInterface{{Interface: "eth1", State: "DROther"}, {Interface: "eth2", State: "dr"}},
		Neighbors: []topology.OSPFNeighbor{
			{RouterID: "1.1.1.1", Interface: "eth1", State: "Full/DR", Role: "DR"},
			{RouterID: "2.2.2.2", Interface: "eth1", State: "2-Way/DROther", Role: "DROther"},
		},
	}
	if r := OSPF("x.ospf", o); r.Status != module.StatusPass {
		t.Errorf("r = %+v", r)
	}
	o.Neighbors = append(o.Neighbors, topology.OSPFNeighbor{RouterID: "3.3.3.3", Interface: "eth2", State: "ExStart"})
	if r := OSPF("x.ospf", o); r.Status != module.StatusFail {
		t.Errorf("r = %+v", r)
	}
	o.Neighbors = o.Neighbors[:2]
	o.Neighbors[1].Role = ""
	if r := OSPF("x.ospf", o); r.Status != module.StatusWarn {
		t.Errorf("r = %+v", r)
	}
	if r := OSPF("x.ospf", &topology.OSPF{Instances: o.Instances}); r.Status != module.StatusWarn {
		t.Errorf("no neighbours = %+v", r)
	}
}

func TestLAGs(t *testing.T) {
	good := topology.LAG{Name: "bond0", Mode: "802.3ad", Members: []topology.LAGMember{
		{Interface: "eno1", LinkUp: true, Aggregated: ptr(true), PartnerSystem: "02:00:00:00:00:01"},
		{Interface: "eno2", LinkUp: true, Aggregated: ptr(true), PartnerSystem: "02:00:00:00:00:01"},
	}}
	if r := LAGs("x.bonds", []topology.LAG{good}); r.Status != module.StatusPass {
		t.Errorf("good = %+v", r)
	}
	split := good
	split.Members = []topology.LAGMember{good.Members[0], {Interface: "eno2", LinkUp: true, Aggregated: ptr(false), PartnerSystem: "02:00:00:00:00:02"}}
	if r := LAGs("x.bonds", []topology.LAG{split}); r.Status != module.StatusWarn {
		t.Errorf("split = %+v", r)
	}
	none := good
	none.Members = []topology.LAGMember{
		{Interface: "eno1", LinkUp: true, Aggregated: ptr(false), PartnerSystem: "00:00:00:00:00:00"},
		{Interface: "eno2", LinkUp: true, Aggregated: ptr(false)},
	}
	if r := LAGs("x.bonds", []topology.LAG{none}); r.Status != module.StatusFail {
		t.Errorf("no partner = %+v", r)
	}
	ab := topology.LAG{Name: "bond1", Mode: "active-backup", Members: []topology.LAGMember{{Interface: "eth0", LinkUp: true}, {Interface: "eth1"}}}
	if r := LAGs("x.bonds", []topology.LAG{ab}); r.Status != module.StatusWarn {
		t.Errorf("backup down = %+v", r)
	}
	ab.Members[0].LinkUp = false
	if r := LAGs("x.bonds", []topology.LAG{ab}); r.Status != module.StatusFail {
		t.Errorf("all down = %+v", r)
	}
	if !topology.NoPartner("65535,00:00:00:00:00:00") || topology.NoPartner("02:00:00:00:00:01") {
		t.Error("NoPartner")
	}
}

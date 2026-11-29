package container

import (
	"strings"
	"testing"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/topology"
)

func TestJoinThroughTheMap(t *testing.T) {
	d := joinData{Host: "h1", Uplink: "ens5", UplinkMTU: 9000}
	checks := []module.CheckResult{{ID: "container.runtime"}}
	var m map[string]any
	{
		out := []module.CheckResult{{ID: "container.runtime"}}
		hh := &host{probe: probe{hostname: d.Host}, uplink: d.Uplink, uplinkMTU: d.UplinkMTU}
		hh.attachJoin(out)
		m = out[0].Details[joinKey].(map[string]any)
	}
	m["container_mtus"] = []any{map[string]any{"container": "docker/web", "mtu": 9000.0}, map[string]any{"container": "docker/db", "mtu": 1500.0}}
	m["subnets"] = []any{map[string]any{"network": "docker network bridge", "subnet": "172.17.0.0/16"}}
	checks[0].Details = map[string]any{joinKey: m}
	snap := &topology.Snapshot{
		Devices: []topology.Device{
			{ID: "h1", Name: "h1", Targets: []string{"h1"}, Addresses: []string{"10.0.0.5"}},
			{ID: "sw1", Name: "sw1", Interfaces: []topology.Interface{{Name: "ether7", MTU: 1500}}},
			{ID: "printer", Name: "printer", Addresses: []string{"172.17.4.20"}},
			{ID: "h1-web", Name: "h1/web", Role: topology.RoleContainer, Addresses: []string{"172.17.0.2"}},
		},
		Links: []topology.Link{{A: topology.Endpoint{Device: "h1", Interface: "ens5"}, B: topology.Endpoint{Device: "sw1", Interface: "ether7"}}},
	}
	got := map[string]module.CheckResult{}
	for _, r := range New().Join(module.JoinInput{Map: snap, Targets: []module.TargetChecks{{Target: inventory.Target{Name: "h1"}, Module: "container", Checks: checks}}}) {
		got[r.ID] = r
	}
	if r := got[CheckSwitchMTU]; r.Status != module.StatusFail || !strings.Contains(r.Message, "docker/web (MTU 9000) send larger frames than sw1 ether7 carries (MTU 1500)") || strings.Contains(r.Message, "docker/db") {
		t.Errorf("switch-mtu: %+v", r)
	}
	if r := got[CheckLANOverlap]; r.Status != module.StatusFail || !strings.Contains(r.Message, "printer (172.17.4.20) is inside docker network bridge 172.17.0.0/16") || strings.Contains(r.Message, "h1/web") {
		t.Errorf("lan-overlap: %+v", r)
	}
	if got := New().Join(module.JoinInput{Targets: []module.TargetChecks{{Target: inventory.Target{Name: "h1"}, Module: "container", Checks: checks}}}); got != nil {
		t.Errorf("no map, no findings: %v", got)
	}
}

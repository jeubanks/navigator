package container

import (
	"context"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/pkg/collector/protocol"
	"github.com/jeubanks/navigator/pkg/container"
	"github.com/jeubanks/navigator/pkg/module"
)

func TestPlanCollector(t *testing.T) {
	sudo := exec{uid: 1000, sudo: true}
	user := exec{uid: 1000}
	cases := []struct {
		vars   map[string]any
		x      exec
		push   bool
		asRoot bool
		why    string
	}{
		{nil, sudo, false, false, "collector_push is off"},
		{map[string]any{"collector_push": true}, sudo, true, true, ""},
		{map[string]any{"collector_push": true}, user, true, false, ""},
		{map[string]any{"collector_push": true, "collector_run_as": "user"}, sudo, true, false, ""},
		{map[string]any{"collector_push": true, "collector_run_as": "root"}, user, false, false, "needs root"},
		{map[string]any{"collector_push": true, "collector_run_as": "root"}, exec{uid: 0}, true, false, ""},
		{map[string]any{"collector_push": true, "collector_policy": "deny"}, sudo, false, false, "policy denies"},
	}
	for i, c := range cases {
		p := planCollector(newEnv(nil, c.vars), c.x)
		if p.push != c.push || p.asRoot != c.asRoot || !strings.Contains(p.why, c.why) {
			t.Errorf("case %d: %+v", i, p)
		}
	}
	p := planCollector(newEnv(nil, map[string]any{"collector_push": true, "collector_timeout": "20s", "collector_max_memory_mb": 64}), sudo)
	if p.opts.Timeout.Seconds() != 20 || p.opts.Limits.MaxRSSMB != 64 || p.opts.Limits.Procs != 1 {
		t.Errorf("opts = %+v", p.opts)
	}
}

// collectorHost is a host as if the collector had read it: an uplink at
// MTU 1450 (a cloud or VXLAN underlay) under Docker's default 1500.
func collectorHost() *host {
	ns := func(mtu int, dns ...string) *protocol.Netns {
		return &protocol.Netns{
			Interfaces: []protocol.Interface{{Name: "lo", MTU: 65536, Up: true}, {Name: "eth0", MTU: mtu, Up: true}},
			DNS:        &protocol.DNS{Nameservers: dns},
		}
	}
	return &host{
		collector: collectorRun{Ran: true},
		hostNetns: &protocol.Netns{
			Interfaces: []protocol.Interface{{Name: "ens5", MTU: 1450, Up: true}, {Name: "docker0", MTU: 1500, Up: true}},
			Routes:     []protocol.Route{{Dst: "default", Dev: "ens5", Gateway: "10.0.0.1"}},
		},
		snaps: []*container.Snapshot{{
			Runtime:  container.Runtime{ID: "docker", Name: "docker"},
			Networks: []container.Network{{Name: "bridge", Driver: "bridge", Bridge: "docker0"}},
			Containers: []container.Container{
				{Name: "web", State: "running", NetworkMode: "bridge", Netns: ns(1500, "127.0.0.53")},
				{Name: "api", State: "running", NetworkMode: "app", Netns: ns(1450, "127.0.0.11")},
				{Name: "edge", State: "running", NetworkMode: "host", Netns: ns(9000)},
				{Name: "db", State: "running", NetworkMode: "bridge", Netns: ns(1450),
					Cgroup: &protocol.Cgroup{OOMKill: 2, MemoryMax: 1 << 30, MemoryCurrent: 100}},
			},
		}},
		down: map[string]string{}, unavailable: map[string]string{},
	}
}

func TestCheckMTUWithCollector(t *testing.T) {
	r := collectorHost().checkMTU(context.Background(), exec{})
	if r.Status != module.StatusFail || !strings.Contains(r.Message, "docker/web eth0 has MTU 1500, above the uplink ens5's 1450") ||
		!strings.Contains(r.Message, "docker network bridge (docker0) has MTU 1500") || strings.Contains(r.Message, "edge") {
		t.Errorf("%s: %s", r.Status, r.Message)
	}
}

func TestCheckDNSWithCollector(t *testing.T) {
	r := collectorHost().checkDNS()
	if r.Status != module.StatusFail || !strings.Contains(r.Message, "docker/web uses nameserver 127.0.0.53") ||
		strings.Contains(r.Message, "api") || !strings.Contains(r.Message, "docker/db has no nameserver") {
		t.Errorf("%s: %s", r.Status, r.Message)
	}
	h := collectorHost()
	h.collector = collectorRun{Reason: "collector_push is off"}
	for i := range h.snaps[0].Containers {
		h.snaps[0].Containers[i].Netns = nil
	}
	if r := h.checkDNS(); r.Status != module.StatusSkip || !strings.Contains(r.Message, "collector_push is off") {
		t.Errorf("without collector: %s: %s", r.Status, r.Message)
	}
}

func TestCheckOOMFromCgroups(t *testing.T) {
	r := collectorHost().checkOOM()
	if r.Status != module.StatusWarn || !strings.Contains(r.Message, "docker/db: the kernel killed 2 of its processes") {
		t.Errorf("%s: %s", r.Status, r.Message)
	}
}

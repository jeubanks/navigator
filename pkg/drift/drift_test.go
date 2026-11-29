package drift

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/jeubanks/navigator/pkg/engine"
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/topology"
)

func facts(target string, data map[string]any) engine.Result {
	return engine.Result{Target: target, Module: "linux", Facts: &module.Facts{Module: "linux", Target: target, Data: data}}
}

func checks(target string, st module.Status, msg string) engine.Result {
	return engine.Result{Target: target, Module: "linux", Checks: []module.CheckResult{{ID: "linux.disk", Module: "linux", Target: target, Status: st, Message: msg}}}
}

func find(r *Report, section, item string) *Change {
	for i, c := range r.Changes {
		if c.Section == section && c.Item == item {
			return &r.Changes[i]
		}
	}
	return nil
}

func TestCompare(t *testing.T) {
	a := &State{
		Targets: []inventory.Target{{Name: "web-1", Kind: "host", Address: "10.0.0.1"}, {Name: "old", Kind: "host"}},
		Facts: []engine.Result{
			facts("web-1", map[string]any{"system": map[string]any{"hostname": "web-1", "kernel": "6.8", "uptime_seconds": 100}}),
			{Target: "db-1", Module: "linux", Error: "timeout"},
		},
		Checks: []engine.Result{checks("web-1", module.StatusPass, "disk 50%")},
	}
	b := &State{
		Targets: []inventory.Target{{Name: "web-1", Kind: "host", Address: "10.0.0.2"}, {Name: "new", Kind: "switch"}},
		Facts: []engine.Result{
			facts("web-1", map[string]any{"system": map[string]any{"hostname": "web-1", "kernel": "6.9", "uptime_seconds": 900}}),
			{Target: "db-1", Module: "linux", Error: "timeout"},
		},
		Checks: []engine.Result{checks("web-1", module.StatusFail, "disk 95%")},
	}
	r := Compare(a, b, Options{})
	if c := find(r, SectionFacts, "linux:system.kernel"); c == nil || c.Before != "6.8" || c.After != "6.9" || c.Change != Changed {
		t.Errorf("kernel change = %+v\n%+v", c, r.Changes)
	}
	if find(r, SectionFacts, "linux:system.uptime_seconds") != nil || r.Ignored != 1 {
		t.Errorf("uptime not ignored: ignored=%d %+v", r.Ignored, r.Changes)
	}
	if c := find(r, SectionConfig, "address"); c == nil || c.Target != "web-1" || c.After != "10.0.0.2" {
		t.Errorf("address change = %+v", c)
	}
	var added, removed bool
	for _, c := range r.Changes {
		if c.Section == SectionConfig && c.Item == "target" {
			added = added || (c.Target == "new" && c.Change == Added)
			removed = removed || (c.Target == "old" && c.Change == Removed)
		}
	}
	if !added || !removed {
		t.Errorf("target add/remove missing: %+v", r.Changes)
	}
	if c := find(r, SectionChecks, "linux.disk"); c == nil || c.Before != "pass: disk 50%" || c.After != "fail: disk 95%" {
		t.Errorf("check change = %+v", c)
	}
	// db-1 failed the same way on both sides: no change for it.
	for _, c := range r.Changes {
		if c.Target == "db-1" {
			t.Errorf("unexpected db-1 change %+v", c)
		}
	}
	if !r.Drifted() || len(r.Skipped) != 1 || r.Skipped[0] != SectionMap {
		t.Errorf("drifted=%v skipped=%v", r.Drifted(), r.Skipped)
	}

	// --all keeps uptime; --only limits; --ignore leaves out more.
	if r := Compare(a, b, Options{All: true}); find(r, SectionFacts, "linux:system.uptime_seconds") == nil {
		t.Error("--all dropped uptime")
	}
	if r := Compare(a, b, Options{Sections: []string{SectionChecks}}); len(r.Changes) != 1 {
		t.Errorf("--only checks = %+v", r.Changes)
	}
	if r := Compare(a, b, Options{Ignore: []string{"system.kernel"}, Sections: []string{SectionFacts}}); r.Drifted() {
		t.Errorf("ignored kernel still drifted: %+v", r.Changes)
	}
	// Same status, new message: only with Messages.
	b.Checks = []engine.Result{checks("web-1", module.StatusPass, "disk 51%")}
	if r := Compare(a, b, Options{Sections: []string{SectionChecks}}); r.Drifted() {
		t.Errorf("message-only change reported: %+v", r.Changes)
	}
	if r := Compare(a, b, Options{Sections: []string{SectionChecks}, Messages: true}); !r.Drifted() {
		t.Error("Messages missed a message change")
	}
	if r := Compare(a, a, Options{}); r.Drifted() {
		t.Errorf("self compare drifted: %+v", r.Changes)
	}
}

func TestCompareMaps(t *testing.T) {
	a := &topology.Snapshot{Schema: topology.Schema, Network: "lab",
		Devices: []topology.Device{{ID: "sw1", Name: "switch1", Role: topology.RoleSwitch, Version: "7.15"}, {ID: "h1", Name: "h1", Role: topology.RoleHost}},
		Links:   []topology.Link{{A: topology.Endpoint{Device: "switch1", Interface: "ether1"}, B: topology.Endpoint{Device: "h1"}, Kind: topology.LinkPhysical, Confidence: topology.Inferred}},
	}
	b := &topology.Snapshot{Schema: topology.Schema, Network: "lab",
		Devices: []topology.Device{{ID: "sw1", Name: "switch1", Role: topology.RoleSwitch, Version: "7.16"}, {ID: "h2", Name: "h2", Role: topology.RoleHost}},
		Links:   []topology.Link{{A: topology.Endpoint{Device: "h1"}, B: topology.Endpoint{Device: "switch1", Interface: "ether1"}, Kind: topology.LinkPhysical, Confidence: topology.Confirmed}},
	}
	ch := CompareMaps(a, b)
	got := map[string]string{}
	for _, c := range ch {
		got[c.Target+" "+c.Item] = c.Change
	}
	want := map[string]string{
		"switch1 version":                   Changed,
		"h1 device":                         Removed,
		"h2 device":                         Added,
		"map:lab link h1 -- switch1:ether1": Changed,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q (all: %v)", k, got[k], v, got)
		}
	}
	if len(ch) != len(want) {
		t.Errorf("changes = %+v", ch)
	}
}

func TestStore(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	for i, op := range []string{"collect", "check", "collect"} {
		r := &Run{Op: op, FinishedAt: at.Add(time.Duration(i) * time.Minute), Results: []engine.Result{facts("web-1", map[string]any{"n": i})}}
		if _, err := SaveRun(filepath.Join(dir, "runs"), r); err != nil {
			t.Fatal(err)
		}
	}
	latest, err := LatestRun(filepath.Join(dir, "runs"), "collect")
	if err != nil || filepath.Base(latest) != "20261128T120200Z-collect.json" {
		t.Fatalf("latest = %s, %v", latest, err)
	}
	if _, err := LatestRun(filepath.Join(dir, "none"), "check"); err == nil {
		t.Error("latest with no runs succeeded")
	}
	st, label, err := Load(latest)
	if err != nil || st.Facts == nil || st.Checks != nil || label == "" {
		t.Fatalf("load run = %+v %q %v", st, label, err)
	}

	bdir := filepath.Join(dir, "baselines")
	b := &Baseline{Name: "golden", CreatedAt: at, State: State{Facts: st.Facts, Maps: map[string]*topology.Snapshot{}}}
	if _, err := SaveBaseline(bdir, b, false); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveBaseline(bdir, b, false); err == nil {
		t.Error("overwrote a baseline without replace")
	}
	if _, err := SaveBaseline(bdir, b, true); err != nil {
		t.Fatal(err)
	}
	bs, err := Baselines(bdir)
	if err != nil || len(bs) != 1 || bs[0].Name != "golden" || bs[0].Maps == nil || bs[0].Checks != nil {
		t.Fatalf("baselines = %+v, %v", bs, err)
	}
	if r := Compare(&bs[0].State, st, Options{}); r.Drifted() {
		t.Errorf("baseline vs its own run drifted: %+v", r.Changes)
	}
}

func TestFlatKeysListsByIdentity(t *testing.T) {
	a := flat(map[string]any{
		"units":     []string{"a.service", "b.service"},
		"neighbors": []map[string]any{{"local": "ether1", "peer": "sw2", "seen": "t1"}, {"local": "ether2", "peer": "sw3", "seen": "t1"}},
		"fs":        []map[string]any{{"mountpoint": "/", "size": 10}},
		"mem":       7206736,
	})
	b := flat(map[string]any{
		"units":     []string{"new.service", "a.service", "b.service"},
		"neighbors": []map[string]any{{"local": "ether0", "peer": "sw1", "seen": "t2"}, {"local": "ether1", "peer": "sw2", "seen": "t2"}, {"local": "ether2", "peer": "sw3", "seen": "t2"}},
		"fs":        []map[string]any{{"mountpoint": "/", "size": 10}},
		"mem":       7206736,
	})
	if a["mem"] != "7206736" || a["fs[/].size"] != "10" {
		t.Errorf("flat = %v", a)
	}
	keep := func(k string) bool { return !matchAny(Volatile, k) }
	ch, _ := kv(SectionFacts, "x", a, b, keep)
	for _, c := range ch {
		if c.Change != Added {
			t.Errorf("unexpected %+v", c)
		}
	}
	// One unit and one neighbour (two keys: local, peer) were added; the
	// neighbours' seen times are volatile.
	if len(ch) != 3 {
		t.Errorf("changes = %+v", ch)
	}
	if !matchAny([]string{"units"}, "units[x.y.service]") || !matchAny([]string{"system.kernel"}, "system.kernel") ||
		matchAny([]string{"service"}, "units[x.service.y]") {
		t.Error("matchAny on labels")
	}
	// Learned MAC and ARP tables, and the links built from them, churn on
	// a live switch; DNS per-link settings on Linux are not left out.
	for _, k := range []string{"bridge_hosts[ether12#62].mac", "arp[10.0.10.5].mac", "fdb[3].port", "links[~73ad6527].a.device"} {
		if !matchAny(Volatile, k) {
			t.Errorf("%s is not volatile", k)
		}
	}
	if matchAny(Volatile, "network.dns.links.eth0") {
		t.Error("network.dns.links.eth0 is volatile")
	}
}

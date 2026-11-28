package linux

import (
	"context"
	"testing"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/transport"
	"github.com/jeubanks/navigator/pkg/transport/fixture"
)

func fixtureEnv(t *testing.T, vars map[string]any) *module.Env {
	t.Helper()
	fx, err := fixture.FromDir("testdata", map[string]string{
		CmdHostname: "hostname.txt",
		CmdUname:    "uname.txt",
		CmdNproc:    "nproc.txt",
		CmdLoadavg:  "loadavg.txt",
		CmdMeminfo:  "meminfo.txt",
		CmdUptime:   "uptime.txt",
	})
	if err != nil {
		t.Fatal(err)
	}
	dial := func(context.Context, inventory.Target) (transport.Transport, error) { return fx, nil }
	return module.NewEnv(inventory.Target{Name: "web-1", Kind: inventory.KindHost, Vars: vars}, dial, nil)
}

func TestCollect(t *testing.T) {
	f, err := New().Collect(context.Background(), fixtureEnv(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"hostname":     "web-1",
		"kernel":       "Linux 6.8.0-45-generic x86_64",
		"cpus":         4,
		"load5":        0.48,
		"mem_total_kb": int64(16303428),
		"mem_avail_kb": int64(8151714),
	}
	for k, v := range want {
		if f.Data[k] != v {
			t.Errorf("%s = %v (%T), want %v", k, f.Data[k], f.Data[k], v)
		}
	}
}

func TestCheck(t *testing.T) {
	checks, err := New().Check(context.Background(), fixtureEnv(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 4 {
		t.Fatalf("got %d checks", len(checks))
	}
	// This fixture has no df or systemctl output, so those checks skip.
	for _, c := range checks {
		want := module.StatusPass
		if c.ID == "linux.filesystems" || c.ID == "linux.services" {
			want = module.StatusSkip
		}
		if c.Status != want {
			t.Errorf("%s = %s, want %s: %s", c.ID, c.Status, want, c.Message)
		}
	}

	// Tighten thresholds through vars: 50% available is below a 60% fail line.
	checks, err = New().Check(context.Background(), fixtureEnv(t, map[string]any{"mem_warn_pct": 70.0, "mem_fail_pct": 60.0, "load_warn_per_cpu": 0.1}))
	if err != nil {
		t.Fatal(err)
	}
	if checks[0].Status != module.StatusWarn {
		t.Errorf("load = %s, want warn", checks[0].Status)
	}
	if checks[1].Status != module.StatusFail {
		t.Errorf("memory = %s, want fail", checks[1].Status)
	}
}

func TestSupports(t *testing.T) {
	info := New().Info()
	if !info.Supports(inventory.Target{Kind: inventory.KindHost}) {
		t.Error("should support host with no platform")
	}
	if info.Supports(inventory.Target{Kind: inventory.KindHost, Platform: "windows"}) {
		t.Error("should not support windows")
	}
}

func TestParseLoadavgError(t *testing.T) {
	if _, err := parseLoadavg("garbage"); err == nil {
		t.Error("expected error")
	}
}

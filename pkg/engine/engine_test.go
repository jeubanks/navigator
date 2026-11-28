package engine

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/topology"
)

type testModule struct {
	name    string
	kind    inventory.Kind
	delay   time.Duration
	fail    bool
	panics  bool
	running *int32
	peak    *int32
}

func (m testModule) Info() module.Info {
	return module.Info{Name: m.name, Kinds: []inventory.Kind{m.kind}}
}

func (m testModule) Collect(ctx context.Context, env *module.Env) (*module.Facts, error) {
	if m.running != nil {
		n := atomic.AddInt32(m.running, 1)
		defer atomic.AddInt32(m.running, -1)
		for {
			p := atomic.LoadInt32(m.peak)
			if n <= p || atomic.CompareAndSwapInt32(m.peak, p, n) {
				break
			}
		}
	}
	if m.panics {
		panic("boom")
	}
	select {
	case <-time.After(m.delay):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if m.fail {
		return nil, errors.New("unreachable")
	}
	return &module.Facts{Data: map[string]any{"hostname": env.Target.Name}}, nil
}

func (m testModule) Check(context.Context, *module.Env) ([]module.CheckResult, error) {
	st := module.StatusPass
	if m.fail {
		st = module.StatusFail
	}
	return []module.CheckResult{{ID: "ok", Status: st}}, nil
}

func hosts(names ...string) []inventory.Target {
	var out []inventory.Target
	for _, n := range names {
		out = append(out, inventory.Target{Name: n, Kind: inventory.KindHost})
	}
	return out
}

func TestRunCollectSortedAndPartialFailure(t *testing.T) {
	reg := module.NewRegistry()
	_ = reg.Register(testModule{name: "a", kind: inventory.KindHost})
	targets := append(hosts("h2", "h1"), inventory.Target{Name: "s1", Kind: inventory.KindSwitch})

	res := New(reg, Options{}).Run(context.Background(), OpCollect, targets)
	if len(res) != 3 {
		t.Fatalf("got %d results", len(res))
	}
	if res[0].Target != "h1" || res[1].Target != "h2" || res[2].Target != "s1" {
		t.Errorf("not sorted: %v %v %v", res[0].Target, res[1].Target, res[2].Target)
	}
	if res[0].Facts == nil || res[0].Facts.Target != "h1" || res[0].Facts.Module != "a" {
		t.Errorf("facts not stamped: %+v", res[0].Facts)
	}
	if res[2].Error == "" {
		t.Error("unsupported target should report an error")
	}
	if !Failed(res) {
		t.Error("Failed should be true with an errored target")
	}
}

func TestRunTimeoutAndPanic(t *testing.T) {
	reg := module.NewRegistry()
	_ = reg.Register(testModule{name: "slow", kind: inventory.KindHost, delay: time.Second})
	_ = reg.Register(testModule{name: "zpanic", kind: inventory.KindHost, panics: true})

	res := New(reg, Options{Timeout: 20 * time.Millisecond}).Run(context.Background(), OpCollect, hosts("h"))
	if len(res) != 2 {
		t.Fatalf("got %d results", len(res))
	}
	if res[0].Error == "" || res[1].Error == "" {
		t.Errorf("want timeout and panic errors, got %q / %q", res[0].Error, res[1].Error)
	}
}

func TestConcurrencyBound(t *testing.T) {
	var running, peak int32
	reg := module.NewRegistry()
	_ = reg.Register(testModule{name: "a", kind: inventory.KindHost, delay: 10 * time.Millisecond, running: &running, peak: &peak})
	New(reg, Options{Concurrency: 2}).Run(context.Background(), OpCollect, hosts("1", "2", "3", "4", "5", "6"))
	if peak > 2 {
		t.Errorf("peak concurrency %d > 2", peak)
	}
}

func TestCheckAndModuleFilter(t *testing.T) {
	reg := module.NewRegistry()
	_ = reg.Register(testModule{name: "good", kind: inventory.KindHost})
	_ = reg.Register(testModule{name: "bad", kind: inventory.KindHost, fail: true})

	res := New(reg, Options{Modules: []string{"good"}}).Run(context.Background(), OpCheck, hosts("h"))
	if len(res) != 1 || res[0].Module != "good" || Failed(res) {
		t.Fatalf("filtered run = %+v", res)
	}
	res = New(reg, Options{}).Run(context.Background(), OpCheck, hosts("h"))
	if !Failed(res) {
		t.Error("failing check should make Failed true")
	}
	if res[0].Checks[0].Target != "h" {
		t.Error("check result not stamped with target")
	}
}

func TestNoModuleMessageNamesSupportedPlatforms(t *testing.T) {
	reg := module.NewRegistry()
	_ = reg.Register(testModule{name: "good", kind: inventory.KindHost})
	res := New(reg, Options{}).Run(context.Background(), OpCollect,
		[]inventory.Target{{Name: "h", Kind: inventory.KindSwitch, Platform: "routeros"}})
	if len(res) != 1 || res[0].Error != `no module supports kind "switch" platform "routeros"` {
		t.Errorf("no kind match: %+v", res)
	}
}

type mapModule struct{ testModule }

func (mapModule) Map(_ context.Context, env *module.Env) (*topology.Observations, error) {
	return &topology.Observations{Device: topology.DeviceInfo{Name: env.Target.Name}}, nil
}

// OpMap runs Mappers, fills Source and Seen, and skips modules without one.
func TestRunMap(t *testing.T) {
	reg := module.NewRegistry()
	_ = reg.Register(mapModule{testModule{name: "m", kind: inventory.KindSwitch}})
	_ = reg.Register(testModule{name: "plain", kind: inventory.KindSwitch})
	res := New(reg, Options{}).Run(context.Background(), OpMap, []inventory.Target{{Name: "sw", Kind: inventory.KindSwitch}})
	if len(res) != 1 || res[0].Module != "m" || res[0].Observations == nil {
		t.Fatalf("results = %+v", res)
	}
	if o := res[0].Observations; o.Source != "sw" || o.Seen.IsZero() {
		t.Errorf("observations = %+v", o)
	}
}

package snmp

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/transport"
	snmpc "github.com/jeubanks/navigator/pkg/transport/snmp"
)

// crs328 is switch1, a MikroTik CRS328-24P-4S+ on RouterOS 7.24, read
// over SNMP v2c.
const crs328 = "testdata/crs328"

// loadWalk reads a recorded walk.
func loadWalk(t testing.TB, dir string) []snmpc.PDU {
	t.Helper()
	f, err := os.Open(filepath.Join(dir, "walk.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	ps, err := snmpc.ParseWalk(f)
	if err != nil {
		t.Fatal(err)
	}
	return ps
}

// fixtureModule returns a module that answers from a recording, and the
// static client so tests can see what was asked.
func fixtureModule(t testing.TB, dir string) (*Module, *snmpc.Static) {
	t.Helper()
	st := snmpc.NewStatic(loadWalk(t, dir))
	m := New()
	m.now = func() time.Time { return time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC) }
	m.dial = func(_ context.Context, cfg snmpc.Config) (snmpc.Client, error) {
		if err := cfg.Validate(); err != nil {
			return nil, err
		}
		return st, nil
	}
	return m, st
}

// fixtureEnv is a v2c target whose community comes from a fake keyring.
func fixtureEnv(vars map[string]any) *module.Env {
	tg := inventory.Target{
		Name: "switch1", Kind: inventory.KindSwitch, Platform: "routeros", Transport: "snmp",
		Address: "192.0.2.2", Credentials: "keyring:switch1-snmp", Vars: vars,
	}
	env := module.NewEnv(tg, nil, nil)
	env.Secrets = &transport.Secrets{Keyring: func(name string) (string, error) { return "test-community", nil }}
	return env
}

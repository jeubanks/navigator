package module

import (
	"context"
	"testing"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/transport"
)

type fake struct{ info Info }

func (f fake) Info() Info { return f.info }
func (f fake) Collect(context.Context, *Env) (*Facts, error) {
	return &Facts{}, nil
}

func TestRegistry(t *testing.T) {
	r := NewRegistry()
	linux := fake{Info{Name: "linux", Kinds: []inventory.Kind{inventory.KindHost}, Platforms: []string{"linux"}, DefaultPlatform: "linux"}}
	ros := fake{Info{Name: "mikrotik", Kinds: []inventory.Kind{inventory.KindSwitch}, Platforms: []string{"routeros"}}}
	for _, m := range []Module{ros, linux} {
		if err := r.Register(m); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Register(linux); err == nil {
		t.Error("duplicate register should fail")
	}
	if err := r.Register(fake{}); err == nil {
		t.Error("empty name should fail")
	}
	if all := r.All(); len(all) != 2 || all[0].Info().Name != "linux" {
		t.Errorf("All not sorted: %v", all)
	}
	if _, ok := r.Get("mikrotik"); !ok {
		t.Error("Get mikrotik")
	}

	host := inventory.Target{Name: "h", Kind: inventory.KindHost}
	if got := r.For(host); len(got) != 1 || got[0].Info().Name != "linux" {
		t.Errorf("For(host) = %v", got)
	}
	sw := inventory.Target{Name: "s", Kind: inventory.KindSwitch, Platform: "ios"}
	if got := r.For(sw); len(got) != 0 {
		t.Errorf("For(ios switch) = %v", got)
	}
	snmp := fake{Info{Name: "snmp", Kinds: []inventory.Kind{inventory.KindSwitch}, Platforms: []string{"snmp"}, Transports: []string{"snmp"}, AnyPlatform: true}}
	ros = fake{Info{Name: "mikrotik", Kinds: []inventory.Kind{inventory.KindSwitch}, Platforms: []string{"routeros"}, Transports: []string{"api", "ssh"}}}
	r2 := NewRegistry()
	for _, m := range []Module{snmp, ros} {
		if err := r2.Register(m); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		platform, transport, want string
	}{
		{"routeros", "ssh", "mikrotik"},
		{"routeros", "snmp", "snmp"},
		{"ios", "snmp", "snmp"},
		{"snmp", "snmp", "snmp"},
		{"ios", "ssh", ""},
		{"routeros", "", "mikrotik"},
		{"ios", "", ""},
	} {
		got := r2.For(inventory.Target{Name: "s", Kind: inventory.KindSwitch, Platform: c.platform, Transport: c.transport})
		names := ""
		for _, m := range got {
			names += m.Info().Name
		}
		if names != c.want {
			t.Errorf("For(%s over %s) = %q, want %q", c.platform, c.transport, names, c.want)
		}
	}
	if caps := Capabilities(linux); len(caps) != 1 || caps[0] != "collect" {
		t.Errorf("caps = %v", caps)
	}
}

func TestEnvDialsLazilyOnce(t *testing.T) {
	calls := 0
	dial := func(context.Context, inventory.Target) (transport.Transport, error) {
		calls++
		return transport.Local{}, nil
	}
	env := NewEnv(inventory.Target{Name: "x"}, dial, nil)
	if calls != 0 {
		t.Fatal("dialled before use")
	}
	for i := 0; i < 3; i++ {
		if _, err := env.Transport(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Errorf("dial calls = %d, want 1", calls)
	}
}

func TestStatusFailed(t *testing.T) {
	for s, want := range map[Status]bool{StatusPass: false, StatusWarn: false, StatusSkip: false, StatusFail: true, StatusError: true} {
		if s.Failed() != want {
			t.Errorf("%s.Failed() = %v", s, !want)
		}
	}
}

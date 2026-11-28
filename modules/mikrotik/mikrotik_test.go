package mikrotik

import (
	"context"
	"errors"
	"testing"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
)

func TestStub(t *testing.T) {
	m := New()
	if !m.Info().Supports(inventory.Target{Kind: inventory.KindSwitch, Platform: "routeros"}) {
		t.Error("should support routeros switches")
	}
	if m.Info().Supports(inventory.Target{Kind: inventory.KindSwitch}) {
		t.Error("should not claim switches with no platform")
	}
	env := module.NewEnv(inventory.Target{Name: "sw"}, nil, nil)
	if _, err := m.Collect(context.Background(), env); !errors.Is(err, module.ErrNotImplemented) {
		t.Errorf("collect err = %v", err)
	}
	checks, err := m.Check(context.Background(), env)
	if err != nil || len(checks) != 1 || checks[0].Status != module.StatusSkip {
		t.Errorf("check = %v, %v", checks, err)
	}
}

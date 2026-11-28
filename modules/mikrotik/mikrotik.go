// Package mikrotik is Navigator's MikroTik RouterOS switch module.
//
// Planned implementation:
//   - RouterOS v7 REST API over HTTPS (/rest/system/resource,
//     /rest/interface, /rest/ip/neighbor) as the primary transport.
//   - SSH CLI fallback (/system resource print, /export) for RouterOS v6.
//   - Discover: LLDP/MNDP neighbours from /ip/neighbor.
//   - Checks: interface errors and link state, CPU and memory, firmware
//     versus RouterOS version, config drift against a baseline export.
//   - Apply: plan from /export diff, safe mode during apply, rollback from a
//     backup export taken first.
package mikrotik

import (
	"context"
	"fmt"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
)

func init() { module.Register(New()) }

// Module is the RouterOS module.
type Module struct{}

// New returns the MikroTik module.
func New() *Module { return &Module{} }

// Info implements module.Module.
func (*Module) Info() module.Info {
	return module.Info{
		Name:        "mikrotik",
		Description: "MikroTik RouterOS switches via REST API or SSH (stub)",
		Kinds:       []inventory.Kind{inventory.KindSwitch},
		Platforms:   []string{"routeros"},
	}
}

// Discover implements module.Discoverer.
func (*Module) Discover(context.Context, *module.Env) ([]inventory.Target, error) {
	return nil, fmt.Errorf("mikrotik discover: %w", module.ErrNotImplemented)
}

// Collect implements module.Collector.
func (*Module) Collect(context.Context, *module.Env) (*module.Facts, error) {
	return nil, fmt.Errorf("mikrotik collect: %w", module.ErrNotImplemented)
}

// Check implements module.Checker. Until checks exist it reports a skip so
// runs over mixed inventories still succeed.
func (*Module) Check(context.Context, *module.Env) ([]module.CheckResult, error) {
	return []module.CheckResult{{
		ID:      "mikrotik.health",
		Status:  module.StatusSkip,
		Message: "RouterOS checks are not implemented yet",
	}}, nil
}

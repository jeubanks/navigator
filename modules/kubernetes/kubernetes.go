// Package kubernetes is Navigator's Kubernetes cluster module.
//
// Planned implementation:
//   - client-go built from the target's kubeconfig and context; no exec
//     transport is used, so env.Transport is never dialled.
//   - Collect: server version, nodes (roles, versions, capacity), namespaces,
//     workload counts.
//   - Discover: nodes as host targets labelled with cluster and role, so the
//     Linux module can run against them over SSH.
//   - Checks: node Ready and pressure conditions, pods in CrashLoopBackOff or
//     Pending, control-plane component health, certificate expiry, version
//     skew between nodes.
//   - Apply: server-side dry run and diff of manifests before apply.
package kubernetes

import (
	"context"
	"fmt"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
)

func init() { module.Register(New()) }

// Module is the Kubernetes module.
type Module struct{}

// New returns the Kubernetes module.
func New() *Module { return &Module{} }

// Info implements module.Module.
func (*Module) Info() module.Info {
	return module.Info{
		Name:            "kubernetes",
		Description:     "Kubernetes clusters via kubeconfig (stub)",
		Kinds:           []inventory.Kind{inventory.KindCluster},
		Platforms:       []string{"kubernetes"},
		DefaultPlatform: "kubernetes",
	}
}

// Discover implements module.Discoverer.
func (*Module) Discover(context.Context, *module.Env) ([]inventory.Target, error) {
	return nil, fmt.Errorf("kubernetes discover: %w", module.ErrNotImplemented)
}

// Collect implements module.Collector.
func (*Module) Collect(context.Context, *module.Env) (*module.Facts, error) {
	return nil, fmt.Errorf("kubernetes collect: %w", module.ErrNotImplemented)
}

// Check implements module.Checker. Until checks exist it reports a skip so
// runs over mixed inventories still succeed.
func (*Module) Check(context.Context, *module.Env) ([]module.CheckResult, error) {
	return []module.CheckResult{{
		ID:      "kubernetes.health",
		Status:  module.StatusSkip,
		Message: "Kubernetes checks are not implemented yet",
	}}, nil
}

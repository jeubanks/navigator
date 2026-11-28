package module

import (
	"fmt"
	"sort"
	"sync"

	"github.com/jeubanks/navigator/pkg/inventory"
)

// Registry holds modules by name.
type Registry struct {
	mu      sync.RWMutex
	modules map[string]Module
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{modules: map[string]Module{}}
}

// Register adds m. It returns an error if the name is empty or taken.
func (r *Registry) Register(m Module) error {
	name := m.Info().Name
	if name == "" {
		return fmt.Errorf("module has no name")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.modules[name]; dup {
		return fmt.Errorf("module %q already registered", name)
	}
	r.modules[name] = m
	return nil
}

// Get returns the named module.
func (r *Registry) Get(name string) (Module, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	m, ok := r.modules[name]
	return m, ok
}

// All returns every module sorted by name.
func (r *Registry) All() []Module {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Module, 0, len(r.modules))
	for _, m := range r.modules {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Info().Name < out[j].Info().Name })
	return out
}

// For returns the modules that support t, sorted by name.
func (r *Registry) For(t inventory.Target) []Module {
	var out []Module
	for _, m := range r.All() {
		if m.Info().Supports(t) {
			out = append(out, m)
		}
	}
	return out
}

var defaultRegistry = NewRegistry()

// Default returns the process-wide registry that built-in modules use.
func Default() *Registry { return defaultRegistry }

// Register adds m to the default registry and panics on error. Call it from
// a module's init function.
func Register(m Module) {
	if err := defaultRegistry.Register(m); err != nil {
		panic(err)
	}
}

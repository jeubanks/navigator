// Package mikrotik is Navigator's MikroTik RouterOS module. Everything it
// does is read-only: REST GETs, or print commands over SSH.
//
// Transports, chosen by the target's transport:
//   - api: the RouterOS v7 REST API (/rest/...) over HTTPS, or plain HTTP
//     only when vars.rest_scheme is "http". Credentials are keyring:<name>
//     or env:<VAR>.
//   - ssh: the RouterOS CLI over the shared SSH pool. v7.13+ answers in
//     JSON through :serialize; older releases, including v6, are read from
//     "print terse".
//
// Collect reports identity, version, resources, firmware, health,
// interfaces, bonds, bridges, bridge ports and VLANs, interface lists,
// addresses, routes, neighbour discovery (MNDP, LLDP, CDP), the bridge host
// (MAC) table, ARP, and the links these imply with confidence labels. Map
// returns the same data as topology observations.
package mikrotik

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/topology"
)

func init() { module.Register(New()) }

// Module is the RouterOS module.
type Module struct {
	// now is a clock for tests.
	now func() time.Time
}

// New returns the MikroTik module.
func New() *Module { return &Module{now: time.Now} }

// Info implements module.Module.
func (*Module) Info() module.Info {
	return module.Info{
		Name:        "mikrotik",
		Description: "MikroTik RouterOS facts, health checks and map data via REST API or SSH (read-only)",
		Kinds:       []inventory.Kind{inventory.KindSwitch},
		Platforms:   []string{"routeros"},
		// A RouterOS target on transport snmp is read by the snmp module.
		Transports: []string{"api", "rest", "ssh"},
	}
}

// restTimeout bounds connect and TLS handshake for the REST client.
const restTimeout = 10 * time.Second

// open returns the source for the target's transport.
func open(ctx context.Context, env *module.Env) (source, error) {
	switch env.Target.Transport {
	case "api", "rest":
		return newRESTSource(env.Target)
	case "ssh":
		tr, err := env.Transport(ctx)
		if err != nil {
			return nil, err
		}
		return &cliSource{tr: tr}, nil
	default:
		return nil, fmt.Errorf("mikrotik: transport %q: use api (REST, RouterOS v7) or ssh", env.Target.Transport)
	}
}

// load reads and parses the device.
func (m *Module) load(ctx context.Context, env *module.Env) (*device, *snapshot, error) {
	src, err := open(ctx, env)
	if err != nil {
		return nil, nil, err
	}
	s, err := read(ctx, src, int(varFloat(env.Target, "max_routes", defaultMaxRoutes)))
	if err != nil {
		return nil, nil, err
	}
	return parse(s), s, nil
}

// Collect implements module.Collector.
func (m *Module) Collect(ctx context.Context, env *module.Env) (*module.Facts, error) {
	d, s, err := m.load(ctx, env)
	if err != nil {
		return nil, err
	}
	now := m.now()
	obs := d.observations(env.Target.Name, now)
	data, err := toMap(d)
	if err != nil {
		return nil, err
	}
	links, err := toAny(topology.Links([]*topology.Observations{obs}))
	if err != nil {
		return nil, err
	}
	data["links"] = links
	data["via"] = s.via
	if len(s.unavailable) > 0 {
		data["unavailable"] = s.unavailable
	}
	return &module.Facts{Module: "mikrotik", Target: env.Target.Name, CollectedAt: now, Data: data}, nil
}

// Map implements module.Mapper.
func (m *Module) Map(ctx context.Context, env *module.Env) (*topology.Observations, error) {
	d, _, err := m.load(ctx, env)
	if err != nil {
		return nil, err
	}
	return d.observations(env.Target.Name, m.now()), nil
}

// Discover implements module.Discoverer: neighbours that identify as
// RouterOS and have an IPv4 address become proposed switch targets.
func (m *Module) Discover(ctx context.Context, env *module.Env) ([]inventory.Target, error) {
	d, _, err := m.load(ctx, env)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []inventory.Target
	for _, n := range d.Neighbors {
		if n.Platform != "MikroTik" || n.Address == "" || n.Identity == "" || seen[n.Identity] {
			continue
		}
		seen[n.Identity] = true
		out = append(out, inventory.Target{
			Name: n.Identity, Kind: inventory.KindSwitch, Platform: "routeros", Address: n.Address,
			Groups: []string{"discovered"},
			Labels: map[string]string{"discovered.by": env.Target.Name, "discovered.via": n.LocalInterface},
		})
	}
	return out, nil
}

// toMap turns a struct into the generic map facts carry, so the table
// renderer can flatten it.
func toMap(v any) (map[string]any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	return m, json.Unmarshal(b, &m)
}

func toAny(v any) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var x any
	return x, json.Unmarshal(b, &x)
}

func varString(t inventory.Target, key string) string {
	s, _ := t.Vars[key].(string)
	return s
}

func varBool(t inventory.Target, key string) bool {
	b, _ := t.Vars[key].(bool)
	return b
}

func varFloat(t inventory.Target, key string, def float64) float64 {
	switch v := t.Vars[key].(type) {
	case int:
		return float64(v)
	case float64:
		return v
	}
	return def
}

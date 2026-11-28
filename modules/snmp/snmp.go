// Package snmp is Navigator's generic SNMP module. It reads any switch or
// router through standard MIBs, with GET and WALK only (never SET), and
// fills the same vendor-neutral topology structs as the vendor modules, so
// maps and checks work the same whatever the vendor.
//
// A target uses it with transport: snmp (or platform: snmp, which implies
// it). v1, v2c and v3 are supported; see pkg/transport/snmp for the vars.
// The community or v3 passwords are credential references
// (keyring:<name>, env:<VAR> or password), never values in the inventory.
//
// MIBs read: SNMPv2-MIB system, IF-MIB (ifTable, ifXTable, ifStackTable),
// EtherLike-MIB duplex, ENTITY-MIB and ENTITY-SENSOR-MIB, HOST-RESOURCES
// (CPU, memory, storage), IP-MIB (addresses, ARP), IP-FORWARD-MIB (routes),
// BRIDGE-MIB and Q-BRIDGE-MIB (bridge ports, PVIDs, VLANs, FDB), LLDP-MIB,
// CISCO-CDP-MIB, BGP4-MIB, OSPF-MIB, IEEE8023-LAG-MIB, and MIKROTIK-MIB
// (serial, firmware, health) on MikroTik devices. Tables an agent lacks
// cost one request each and are skipped.
package snmp

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/topology"
	snmpc "github.com/jeubanks/navigator/pkg/transport/snmp"
)

func init() { module.Register(New()) }

// Module is the SNMP module.
type Module struct {
	now func() time.Time
	// dial opens the client; tests replace it.
	dial func(ctx context.Context, cfg snmpc.Config) (snmpc.Client, error)
}

// New returns the SNMP module.
func New() *Module { return &Module{now: time.Now, dial: snmpc.Dial} }

// Info implements module.Module.
func (*Module) Info() module.Info {
	return module.Info{
		Name:        "snmp",
		Description: "Any switch or router over SNMP v1/v2c/v3 through standard MIBs: facts, health checks and map data (read-only)",
		Kinds:       []inventory.Kind{inventory.KindSwitch},
		Platforms:   []string{"snmp"},
		Transports:  []string{"snmp"},
		AnyPlatform: true,
	}
}

// Read limits; targets override them through vars.
const (
	defaultMaxRows   = 50000 // snmp_max_rows, per column
	defaultMaxRoutes = 20000 // max_routes
)

// load polls the target and parses what it returned.
func (m *Module) load(ctx context.Context, env *module.Env) (*device, *snapshot, error) {
	cfg, err := snmpc.ConfigFrom(env.Target, env.Secret)
	if err != nil {
		return nil, nil, err
	}
	c, err := m.dial(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = c.Close() }()
	lim := readLimits{
		maxRows:   int(varFloat(env.Target, "snmp_max_rows", defaultMaxRows)),
		maxRoutes: int(varFloat(env.Target, "max_routes", defaultMaxRoutes)),
	}
	s, err := read(ctx, c, "snmp v"+string(cfg.Version), lim)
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
	return &module.Facts{Module: "snmp", Target: env.Target.Name, CollectedAt: now, Data: data}, nil
}

// Map implements module.Mapper.
func (m *Module) Map(ctx context.Context, env *module.Env) (*topology.Observations, error) {
	d, _, err := m.load(ctx, env)
	if err != nil {
		return nil, err
	}
	return d.observations(env.Target.Name, m.now()), nil
}

// Discover implements module.Discoverer: LLDP and CDP neighbours that are
// switches or routers and have an IPv4 address become proposed SNMP
// targets, with the seed's SNMP settings and credentials reference.
func (m *Module) Discover(ctx context.Context, env *module.Env) ([]inventory.Target, error) {
	d, _, err := m.load(ctx, env)
	if err != nil {
		return nil, err
	}
	return proposals(d, env.Target), nil
}

func proposals(d *device, seed inventory.Target) []inventory.Target {
	seen := map[string]bool{}
	var out []inventory.Target
	for _, n := range d.Neighbors {
		if n.Address == "" || n.Identity == "" || seen[n.Identity] || !infra(n) {
			continue
		}
		seen[n.Identity] = true
		t := inventory.Target{
			Name: n.Identity, Kind: inventory.KindSwitch, Platform: "snmp", Transport: "snmp", Address: n.Address,
			User: seed.User, Credentials: seed.Credentials,
			Groups: []string{"discovered"},
			Labels: map[string]string{"discovered.by": seed.Name, "discovered.via": n.LocalInterface},
		}
		if vars := snmpVars(seed); len(vars) > 0 {
			t.Vars = vars
		}
		out = append(out, t)
	}
	return out
}

// infra reports whether a neighbour is a switch or router. Access points
// often set the router bit too, so wlan-ap without bridge is not one.
func infra(n topology.Neighbor) bool {
	if slices.Contains(n.Capabilities, "wlan-ap") && !slices.Contains(n.Capabilities, "bridge") {
		return false
	}
	for _, c := range n.Capabilities {
		switch c {
		case "bridge", "router", "switch":
			return true
		}
	}
	return n.Platform == "MikroTik"
}

// snmpVars copies the seed's SNMP settings for discovered targets.
func snmpVars(t inventory.Target) map[string]any {
	out := map[string]any{}
	for _, k := range []string{
		snmpc.VarVersion, snmpc.VarUser, snmpc.VarSecurityLevel, snmpc.VarAuthProtocol,
		snmpc.VarPrivProtocol, snmpc.VarPrivCredentials, snmpc.VarContext,
	} {
		if v, ok := t.Vars[k]; ok {
			out[k] = v
		}
	}
	return out
}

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

func varFloat(t inventory.Target, key string, def float64) float64 {
	switch v := t.Vars[key].(type) {
	case int:
		return float64(v)
	case float64:
		return v
	}
	return def
}

package cli

import (
	"github.com/jeubanks/navigator/pkg/engine"
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/topology"
)

// joinChecks runs the checks that look across targets (module.Joiner)
// over a nav check run's results, with the network's latest saved map
// when there is one. Each joiner sees only its own module's results.
func (o *options) joinChecks(results []engine.Result, targets []inventory.Target, network string) []engine.Result {
	byName := map[string]inventory.Target{}
	for _, t := range targets {
		byName[t.Name] = t
	}
	var snap *topology.Snapshot
	loaded := false
	var out []engine.Result
	for _, m := range o.reg.All() {
		j, ok := m.(module.Joiner)
		if !ok {
			continue
		}
		name := m.Info().Name
		var in module.JoinInput
		for _, r := range results {
			if r.Module == name && r.Error == "" {
				in.Targets = append(in.Targets, module.TargetChecks{Target: byName[r.Target], Module: name, Checks: r.Checks})
			}
		}
		if len(in.Targets) == 0 {
			continue
		}
		if !loaded {
			loaded = true
			if st, err := o.store(); err == nil {
				if path, err := st.Latest(network); err == nil {
					snap, _ = topology.Load(path)
				}
			}
		}
		in.Map = snap
		if checks := j.Join(in); len(checks) > 0 {
			out = append(out, engine.Result{Target: "join", Module: name, Checks: checks})
		}
	}
	return out
}

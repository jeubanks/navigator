package container

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jeubanks/navigator/internal/version"
	"github.com/jeubanks/navigator/pkg/collector"
	"github.com/jeubanks/navigator/pkg/collector/protocol"
	"github.com/jeubanks/navigator/pkg/module"
)

// PolicyDeny in vars.collector_policy (set by nav from the project's
// policy) forbids pushing the collector whatever the inventory says.
const PolicyDeny = "deny"

// collectorPlan is how the collector should run for a target, from vars.
type collectorPlan struct {
	push   bool
	why    string // when not pushing: why not
	asRoot bool
	opts   collector.Options
}

func planCollector(env *module.Env, x exec) collectorPlan {
	vars := env.Target.Vars
	if strVar(vars, "collector_policy") == PolicyDeny {
		return collectorPlan{why: "the project's policy denies pushing the collector"}
	}
	if !boolVar(vars, "collector_push", false) {
		return collectorPlan{why: "collector_push is off"}
	}
	p := collectorPlan{push: true}
	switch strings.ToLower(strVar(vars, "collector_run_as")) {
	case "root":
		if x.uid != 0 && !x.sudo {
			return collectorPlan{why: "collector_run_as: root " + errNeedsRoot.Error()}
		}
		p.asRoot = x.uid != 0
	case "user":
	default: // auto
		p.asRoot = x.uid != 0 && x.sudo
	}
	p.opts = collector.Options{
		AsRoot:     p.asRoot,
		Dir:        strVar(vars, "collector_dir"),
		Timeout:    durationVar(vars, "collector_timeout", 60*time.Second),
		NavVersion: version.Version,
		Nice:       intVar(vars, "collector_nice", 19),
		Limits: protocol.Limits{
			MaxRSSMB:    intVar(vars, "collector_max_memory_mb", 256),
			MaxOutputMB: 32,
			Procs:       intVar(vars, "collector_cpus", 1),
			Workers:     intVar(vars, "container_workers", 4),
		},
	}
	if version.Version == "dev" {
		p.opts.NavVersion = "" // dev builds accept dev collectors
	}
	return p
}

// collectorRun records one collector run for facts.
type collectorRun struct {
	Ran      bool   `json:"ran"`
	Reason   string `json:"reason,omitempty"`
	Error    string `json:"error,omitempty"`
	AsRoot   bool   `json:"as_root,omitempty"`
	Arch     string `json:"arch,omitempty"`
	Source   string `json:"source,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
	Dir      string `json:"dir,omitempty"`
	Millis   int64  `json:"duration_ms,omitempty"`
	EUID     int    `json:"euid,omitempty"`
	Truncate bool   `json:"truncated,omitempty"`
}

// runCollector pushes the collector for the running containers' namespaces
// and cgroups, and attaches what it read to them and to the host.
func (h *host) runCollector(ctx context.Context, env *module.Env, x exec) {
	p := planCollector(env, x)
	if !p.push {
		h.collector = collectorRun{Reason: p.why}
		return
	}
	var pids []int
	for _, s := range h.snaps {
		for _, c := range s.Containers {
			if c.Running() && c.PID > 0 {
				pids = append(pids, c.PID)
			}
		}
	}
	tasks := []protocol.Task{{ID: "netns", Kind: protocol.KindNetns, PIDs: pids}}
	if len(pids) > 0 {
		tasks = append(tasks, protocol.Task{ID: "cgroup", Kind: protocol.KindCgroup, PIDs: pids})
	}
	res, err := collector.Run(ctx, x.tr, p.opts, tasks)
	if err != nil {
		h.collector = collectorRun{Error: err.Error(), AsRoot: p.asRoot}
		h.unavailable["collector"] = err.Error()
		env.Log.Debug("collector failed", "err", err)
		return
	}
	r := res.Response
	h.collector = collectorRun{
		Ran: true, AsRoot: p.asRoot, Arch: res.Build.GOARCH, Source: res.Build.Source, SHA256: res.Build.SHA256,
		Dir: res.Dir, Millis: res.Duration.Milliseconds(), EUID: r.EUID, Truncate: r.Truncated,
	}
	env.Log.Info("collector ran", "dir", res.Dir, "arch", res.Build.GOARCH, "root", p.asRoot, "took", res.Duration)
	var netns protocol.NetnsResult
	var cgroups protocol.CgroupResult
	for _, t := range r.Results {
		if !t.OK {
			h.unavailable["collector "+t.ID] = t.Error
			continue
		}
		switch t.ID {
		case "netns":
			_ = json.Unmarshal(t.Data, &netns)
		case "cgroup":
			_ = json.Unmarshal(t.Data, &cgroups)
		}
	}
	if ns, ok := netns["0"]; ok {
		h.hostNetns = &ns
	}
	for _, s := range h.snaps {
		for i := range s.Containers {
			c := &s.Containers[i]
			if c.PID <= 0 {
				continue
			}
			key := strconv.Itoa(c.PID)
			if ns, ok := netns[key]; ok {
				c.Netns = &ns
			}
			if cg, ok := cgroups[key]; ok {
				c.Cgroup = &cg
			}
		}
	}
}

func strVar(vars map[string]any, key string) string {
	if v, ok := vars[key]; ok && v != nil {
		return fmt.Sprint(v)
	}
	return ""
}

func durationVar(vars map[string]any, key string, def time.Duration) time.Duration {
	switch v := vars[key].(type) {
	case string:
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
		if n, err := strconv.Atoi(v); err == nil {
			return time.Duration(n) * time.Second
		}
	case int, int64, uint64, float64:
		return time.Duration(intVar(vars, key, 0)) * time.Second
	}
	return def
}

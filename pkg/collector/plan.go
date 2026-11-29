package collector

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jeubanks/navigator/pkg/collector/protocol"
)

// PolicyDeny in vars.collector_policy (set by nav from the project's
// policy) forbids pushing the collector whatever the inventory says.
const PolicyDeny = "deny"

// Plan is how the collector should run for a target, from its vars:
// collector_push, collector_run_as, collector_dir, collector_timeout,
// collector_max_memory_mb, collector_cpus, collector_nice,
// collector_sandbox.
type Plan struct {
	Push   bool
	Why    string // when not pushing: why not
	AsRoot bool
	Opts   Options
}

// ErrNeedsRoot explains why root-only work was skipped.
const needsRoot = "needs root: set become_credentials or vars.sudo"

// PlanFor reads the plan. uid is the login user's; sudo says whether nav
// may use sudo on the target; navVersion pins embedded builds ("dev" or
// empty accepts any).
func PlanFor(vars map[string]any, uid int, sudo bool, navVersion string) Plan {
	if str(vars["collector_policy"]) == PolicyDeny {
		return Plan{Why: "the project's policy denies pushing the collector"}
	}
	if b, _ := vars["collector_push"].(bool); !b {
		return Plan{Why: "collector_push is off"}
	}
	p := Plan{Push: true}
	sandbox := strings.ToLower(str(vars["collector_sandbox"]))
	switch sandbox {
	case "", protocol.SandboxWarn, protocol.SandboxFiles, protocol.SandboxFull:
	default:
		return Plan{Why: fmt.Sprintf("collector_sandbox %q is not warn, files or full", sandbox)}
	}
	switch strings.ToLower(str(vars["collector_run_as"])) {
	case "root":
		if uid != 0 && !sudo {
			return Plan{Why: "collector_run_as: root " + needsRoot}
		}
		p.AsRoot = uid != 0
	case "user":
	default: // auto
		p.AsRoot = uid != 0 && sudo
	}
	if navVersion == "dev" {
		navVersion = ""
	}
	p.Opts = Options{
		AsRoot:     p.AsRoot,
		Dir:        str(vars["collector_dir"]),
		Timeout:    duration(vars["collector_timeout"], 60*time.Second),
		NavVersion: navVersion,
		Nice:       num(vars["collector_nice"], 19),
		Sandbox:    sandbox,
		Limits: protocol.Limits{
			MaxRSSMB:    num(vars["collector_max_memory_mb"], 256),
			MaxOutputMB: 32,
			Procs:       num(vars["collector_cpus"], 1),
			Workers:     num(vars["container_workers"], 4),
		},
	}
	return p
}

func str(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

func num(v any, def int) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case uint64:
		return int(x) //nolint:gosec // small config values
	case float64:
		return int(x)
	case string:
		if n, err := strconv.Atoi(x); err == nil {
			return n
		}
	}
	return def
}

func duration(v any, def time.Duration) time.Duration {
	switch x := v.(type) {
	case string:
		if d, err := time.ParseDuration(x); err == nil {
			return d
		}
		if n, err := strconv.Atoi(x); err == nil {
			return time.Duration(n) * time.Second
		}
	case int, int64, uint64, float64:
		return time.Duration(num(x, 0)) * time.Second
	}
	return def
}

// Package linux is Navigator's Linux host diagnostics module. It runs plain
// shell commands over any exec transport (local or SSH).
package linux

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/transport"
)

// Commands the module runs. Exported so fixtures can be keyed on them.
const (
	CmdHostname = "hostname"
	CmdUname    = "uname -srm"
	CmdNproc    = "nproc"
	CmdLoadavg  = "cat /proc/loadavg"
	CmdMeminfo  = "cat /proc/meminfo"
	CmdUptime   = "cat /proc/uptime"
)

// Thresholds for the built-in checks. Targets can override them through
// vars: load_warn_per_cpu, mem_warn_pct, mem_fail_pct.
const (
	defaultLoadWarnPerCPU = 2.0
	defaultMemWarnPct     = 10.0
	defaultMemFailPct     = 5.0
)

func init() { module.Register(New()) }

// Module implements module.Collector and module.Checker for Linux hosts.
type Module struct{}

// New returns the Linux module.
func New() *Module { return &Module{} }

// Info implements module.Module.
func (*Module) Info() module.Info {
	return module.Info{
		Name:            "linux",
		Description:     "Linux host facts and health checks (load, memory)",
		Kinds:           []inventory.Kind{inventory.KindHost},
		Platforms:       []string{"linux"},
		DefaultPlatform: "linux",
	}
}

// Collect implements module.Collector.
func (*Module) Collect(ctx context.Context, env *module.Env) (*module.Facts, error) {
	tr, err := hostTransport(ctx, env)
	if err != nil {
		return nil, err
	}
	s, err := gather(ctx, tr)
	if err != nil {
		return nil, err
	}
	return &module.Facts{Data: map[string]any{
		"hostname":       s.hostname,
		"kernel":         s.kernel,
		"cpus":           s.cpus,
		"load1":          s.load[0],
		"load5":          s.load[1],
		"load15":         s.load[2],
		"mem_total_kb":   s.memTotalKB,
		"mem_avail_kb":   s.memAvailKB,
		"uptime_seconds": s.uptimeSec,
	}}, nil
}

// Check implements module.Checker.
func (*Module) Check(ctx context.Context, env *module.Env) ([]module.CheckResult, error) {
	tr, err := hostTransport(ctx, env)
	if err != nil {
		return nil, err
	}
	s, err := gather(ctx, tr)
	if err != nil {
		return nil, err
	}
	vars := env.Target.Vars
	return []module.CheckResult{
		checkLoad(s, floatVar(vars, "load_warn_per_cpu", defaultLoadWarnPerCPU)),
		checkMemory(s, floatVar(vars, "mem_warn_pct", defaultMemWarnPct), floatVar(vars, "mem_fail_pct", defaultMemFailPct)),
	}, nil
}

func checkLoad(s *snapshot, warnPerCPU float64) module.CheckResult {
	per := s.load[1] / float64(max(s.cpus, 1))
	r := module.CheckResult{
		ID:      "linux.load",
		Status:  module.StatusPass,
		Message: fmt.Sprintf("5m load %.2f on %d CPUs (%.2f per CPU)", s.load[1], s.cpus, per),
		Details: map[string]any{"load5": s.load[1], "cpus": s.cpus, "per_cpu": per, "warn_per_cpu": warnPerCPU},
	}
	if per > warnPerCPU {
		r.Status = module.StatusWarn
	}
	return r
}

func checkMemory(s *snapshot, warnPct, failPct float64) module.CheckResult {
	pct := 0.0
	if s.memTotalKB > 0 {
		pct = float64(s.memAvailKB) / float64(s.memTotalKB) * 100
	}
	r := module.CheckResult{
		ID:      "linux.memory",
		Status:  module.StatusPass,
		Message: fmt.Sprintf("%.1f%% memory available", pct),
		Details: map[string]any{"avail_pct": pct, "warn_pct": warnPct, "fail_pct": failPct},
	}
	switch {
	case pct < failPct:
		r.Status = module.StatusFail
	case pct < warnPct:
		r.Status = module.StatusWarn
	}
	return r
}

type snapshot struct {
	hostname   string
	kernel     string
	cpus       int
	load       [3]float64
	memTotalKB int64
	memAvailKB int64
	uptimeSec  float64
}

// controllerOS is the OS nav runs on; a variable so tests can override it.
var controllerOS = runtime.GOOS

// ErrNotLinuxController is returned when the module is asked to inspect the
// local machine and that machine is not Linux.
var ErrNotLinuxController = errors.New("the linux module reads /proc, so local targets need a Linux controller; use transport: ssh for remote Linux hosts")

func hostTransport(ctx context.Context, env *module.Env) (transport.Transport, error) {
	tr, err := env.Transport(ctx)
	if err != nil {
		return nil, err
	}
	if _, local := tr.(transport.Local); local && controllerOS != "linux" {
		return nil, fmt.Errorf("%w (this machine is %s)", ErrNotLinuxController, controllerOS)
	}
	return tr, nil
}

func gather(ctx context.Context, tr transport.Transport) (*snapshot, error) {
	run := func(cmd string) (string, error) {
		res, err := tr.Run(ctx, cmd)
		if err != nil {
			return "", fmt.Errorf("%s: %w", cmd, err)
		}
		if res.ExitCode != 0 {
			return "", fmt.Errorf("%s: exit %d: %s", cmd, res.ExitCode, strings.TrimSpace(res.Stderr))
		}
		return strings.TrimSpace(res.Stdout), nil
	}
	var s snapshot
	var err error
	if s.hostname, err = run(CmdHostname); err != nil {
		return nil, err
	}
	if s.kernel, err = run(CmdUname); err != nil {
		return nil, err
	}
	out, err := run(CmdNproc)
	if err != nil {
		return nil, err
	}
	if s.cpus, err = strconv.Atoi(out); err != nil {
		return nil, fmt.Errorf("parse nproc %q: %w", out, err)
	}
	if out, err = run(CmdLoadavg); err != nil {
		return nil, err
	}
	if s.load, err = parseLoadavg(out); err != nil {
		return nil, err
	}
	if out, err = run(CmdMeminfo); err != nil {
		return nil, err
	}
	mem := parseMeminfo(out)
	s.memTotalKB, s.memAvailKB = mem["MemTotal"], mem["MemAvailable"]
	if out, err = run(CmdUptime); err != nil {
		return nil, err
	}
	if f := strings.Fields(out); len(f) > 0 {
		s.uptimeSec, _ = strconv.ParseFloat(f[0], 64)
	}
	return &s, nil
}

func parseLoadavg(s string) ([3]float64, error) {
	var out [3]float64
	f := strings.Fields(s)
	if len(f) < 3 {
		return out, fmt.Errorf("parse loadavg %q", s)
	}
	for i := 0; i < 3; i++ {
		v, err := strconv.ParseFloat(f[i], 64)
		if err != nil {
			return out, fmt.Errorf("parse loadavg %q: %w", s, err)
		}
		out[i] = v
	}
	return out, nil
}

// parseMeminfo returns /proc/meminfo values in kB.
func parseMeminfo(s string) map[string]int64 {
	out := map[string]int64{}
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) == 0 {
			continue
		}
		if n, err := strconv.ParseInt(f[0], 10, 64); err == nil {
			out[strings.TrimSpace(k)] = n
		}
	}
	return out
}

func floatVar(vars map[string]any, key string, def float64) float64 {
	switch v := vars[key].(type) {
	case float64:
		return v
	case int:
		return float64(v)
	default:
		return def
	}
}

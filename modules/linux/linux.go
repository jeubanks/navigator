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
	"github.com/jeubanks/navigator/pkg/netcheck"
	"github.com/jeubanks/navigator/pkg/timesync"
	"github.com/jeubanks/navigator/pkg/topology"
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
// vars: load_warn_per_cpu, mem_warn_pct, mem_fail_pct, fs_warn_pct,
// fs_fail_pct.
const (
	defaultLoadWarnPerCPU = 2.0
	defaultMemWarnPct     = 10.0
	defaultMemFailPct     = 5.0
	defaultFSWarnPct      = 85.0
	defaultFSFailPct      = 95.0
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
		Description:     "Linux host facts (system, storage, services, users, network) and health checks",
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
	// The clock first, alone, so the reading's round trip is short.
	clock, clockErr := readClock(ctx, tr)
	r := newRunner(ctx, tr)
	// Start the OS and unit probes alongside the core commands; the
	// extended sections pick their commands from them.
	r.prefetch(append([]string{CmdOSRelease, CmdUnits, CmdTimeUnits}, coreCommands...)...)
	s, err := gather(r)
	if err != nil {
		return nil, err
	}
	data := map[string]any{
		"hostname":       s.hostname,
		"kernel":         s.kernel,
		"cpus":           s.cpus,
		"load1":          s.load[0],
		"load5":          s.load[1],
		"load15":         s.load[2],
		"mem_total_kb":   s.memTotalKB,
		"mem_avail_kb":   s.memAvailKB,
		"swap_total_kb":  s.swapTotalKB,
		"swap_free_kb":   s.swapFreeKB,
		"uptime_seconds": s.uptimeSec,
	}
	ext := gatherExtended(r, boolVar(env.Target.Vars, "sudo") || env.Target.BecomeCredentials != "")
	for k, v := range ext.data {
		data[k] = v
	}
	if m, err := toMap(gatherNTP(r, clock, clockErr)); err == nil {
		data["ntp"] = m
	}
	if len(ext.unavailable) > 0 {
		data["unavailable"] = ext.unavailable
		env.Log.Debug("some linux facts unavailable", "sections", ext.unavailable)
	}
	return &module.Facts{Data: data}, nil
}

// Check implements module.Checker.
func (*Module) Check(ctx context.Context, env *module.Env) ([]module.CheckResult, error) {
	tr, err := hostTransport(ctx, env)
	if err != nil {
		return nil, err
	}
	clock, clockErr := readClock(ctx, tr)
	r := newRunner(ctx, tr)
	sudo := boolVar(env.Target.Vars, "sudo") || env.Target.BecomeCredentials != ""
	wrap := func(cmd string) string {
		if sudo && sudoCommands[cmd] {
			return sudoPrefix + cmd
		}
		return cmd
	}
	units := parseUnits(r.get(CmdUnits))
	pre := append([]string{CmdDf, CmdDfInodes, CmdMounts, CmdServices, CmdBonding, CmdTime, CmdTimeUnits}, coreCommands...)
	pre = append(pre, routingCommands(units, wrap)...)
	r.prefetch(append(pre, networkCommands(env.Target.Vars, units)...)...)
	s, err := gather(r)
	if err != nil {
		return nil, err
	}
	vars := env.Target.Vars
	rt := gatherRouting(r, &extended{data: map[string]any{}, unavailable: map[string]string{}}, units, wrap, nil)
	var lags []topology.LAG
	if out, err := r.ok(CmdBonding); err == nil {
		lags = parseProcBonding(out)
	}
	res := []module.CheckResult{
		checkLoad(s, floatVar(vars, "load_warn_per_cpu", defaultLoadWarnPerCPU)),
		checkMemory(s, floatVar(vars, "mem_warn_pct", defaultMemWarnPct), floatVar(vars, "mem_fail_pct", defaultMemFailPct)),
		checkFilesystems(r, floatVar(vars, "fs_warn_pct", defaultFSWarnPct), floatVar(vars, "fs_fail_pct", defaultFSFailPct)),
		checkServices(r),
		netcheck.BGP("linux.bgp", rt.BGP),
		netcheck.OSPF("linux.ospf", rt.OSPF),
		netcheck.LAGs("linux.bonds", lags),
	}
	res = append(res, timesync.Check("linux", gatherNTP(r, clock, clockErr), timesync.OptionsFrom(vars))...)
	return append(res, networkChecks(r, vars, units)...), nil
}

// checkFilesystems fails when a filesystem is nearly out of space or inodes,
// and warns when one is mounted read-only.
func checkFilesystems(run *runner, warnPct, failPct float64) module.CheckResult {
	r := module.CheckResult{ID: "linux.filesystems", Status: module.StatusPass}
	o := run.get(CmdDf)
	if o.err != nil || strings.TrimSpace(o.stdout) == "" {
		r.Status = module.StatusSkip
		if err := o.failure(CmdDf); err != nil {
			r.Message = "cannot read filesystems: " + err.Error()
		} else {
			r.Message = "cannot read filesystems: df printed nothing"
		}
		return r
	}
	fss := parseFilesystems(o.stdout, run.get(CmdDfInodes).stdout, run.get(CmdMounts).stdout)
	var worst float64
	var worstAt string
	var problems []string
	for _, fs := range fss {
		mp := fs["mountpoint"].(string)
		for _, k := range []string{"used_pct", "inodes_used_pct"} {
			p, ok := fs[k].(float64)
			if !ok {
				continue
			}
			if p > worst {
				worst, worstAt = p, mp
			}
			what := "space"
			if k == "inodes_used_pct" {
				what = "inodes"
			}
			switch {
			case p >= failPct:
				r.Status = module.StatusFail
				problems = append(problems, fmt.Sprintf("%s %.0f%% %s used", mp, p, what))
			case p >= warnPct:
				if r.Status == module.StatusPass {
					r.Status = module.StatusWarn
				}
				problems = append(problems, fmt.Sprintf("%s %.0f%% %s used", mp, p, what))
			}
		}
		// A filesystem the kernel remounted read-only after errors is
		// worth a warning; /boot/efi or squashfs-style mounts set ro on
		// purpose, so only warn for the root and data mounts.
		if ro, _ := fs["readonly"].(bool); ro && (mp == "/" || mp == "/var" || mp == "/home" || mp == "/tmp") {
			if r.Status == module.StatusPass {
				r.Status = module.StatusWarn
			}
			problems = append(problems, mp+" is read-only")
		}
	}
	r.Details = map[string]any{"filesystems": len(fss), "worst_pct": worst, "worst_mountpoint": worstAt, "warn_pct": warnPct, "fail_pct": failPct}
	if len(problems) > 0 {
		r.Message = strings.Join(problems, "; ")
	} else {
		r.Message = fmt.Sprintf("%d filesystems, fullest %s at %.0f%%", len(fss), worstAt, worst)
	}
	return r
}

// checkServices warns when systemd has failed units.
func checkServices(run *runner) module.CheckResult {
	r := module.CheckResult{ID: "linux.services", Status: module.StatusPass}
	out, err := run.ok(CmdServices)
	if err != nil {
		r.Status = module.StatusSkip
		r.Message = "cannot list services: " + err.Error()
		return r
	}
	svc := parseServices(out, "")
	failed := svc["failed"].([]string)
	r.Details = map[string]any{"failed": failed, "running": svc["running"]}
	if len(failed) > 0 {
		r.Status = module.StatusWarn
		r.Message = fmt.Sprintf("%d failed: %s", len(failed), strings.Join(failed, ", "))
		return r
	}
	r.Message = fmt.Sprintf("%d running, none failed", svc["running"])
	return r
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
	hostname    string
	kernel      string
	cpus        int
	load        [3]float64
	memTotalKB  int64
	memAvailKB  int64
	swapTotalKB int64
	swapFreeKB  int64
	uptimeSec   float64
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

// coreCommands are the commands gather needs; any failure fails the target.
var coreCommands = []string{CmdHostname, CmdUname, CmdNproc, CmdLoadavg, CmdMeminfo, CmdUptime}

func gather(r *runner) (*snapshot, error) {
	r.prefetch(coreCommands...)
	run := func(cmd string) (string, error) {
		o := r.get(cmd)
		if o.err != nil {
			return "", fmt.Errorf("%s: %w", cmd, o.err)
		}
		if o.code != 0 {
			return "", fmt.Errorf("%s: exit %d: %s", cmd, o.code, strings.TrimSpace(o.stderr))
		}
		return strings.TrimSpace(o.stdout), nil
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
	s.swapTotalKB, s.swapFreeKB = mem["SwapTotal"], mem["SwapFree"]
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

func boolVar(vars map[string]any, key string) bool {
	v, _ := vars[key].(bool)
	return v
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

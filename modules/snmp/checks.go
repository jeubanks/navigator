package snmp

import (
	"context"
	"fmt"
	"strings"

	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/netcheck"
	"github.com/jeubanks/navigator/pkg/timesync"
	"github.com/jeubanks/navigator/pkg/topology"
)

// Check thresholds; targets override them through vars, with the same
// names as the mikrotik module.
const (
	defaultCPUWarnPct     = 80.0 // cpu_warn_pct
	defaultCPUFailPct     = 95.0 // cpu_fail_pct
	defaultMemWarnPct     = 10.0 // mem_warn_pct (free)
	defaultMemFailPct     = 5.0  // mem_fail_pct (free)
	defaultStorageWarnPct = 10.0 // storage_warn_pct (free)
	defaultStorageFailPct = 5.0  // storage_fail_pct (free)
	defaultTempWarnC      = 70.0 // temp_warn_c
	defaultTempFailC      = 85.0 // temp_fail_c
	defaultIfErrorWarnPct = 0.1  // if_error_warn_pct of packets
)

// Check implements module.Checker.
func (m *Module) Check(ctx context.Context, env *module.Env) ([]module.CheckResult, error) {
	d, _, err := m.load(ctx, env)
	if err != nil {
		return nil, err
	}
	t := env.Target
	out := []module.CheckResult{
		checkCPU(d, varFloat(t, "cpu_warn_pct", defaultCPUWarnPct), varFloat(t, "cpu_fail_pct", defaultCPUFailPct)),
		checkFree("snmp.memory", "memory", d.Memory, varFloat(t, "mem_warn_pct", defaultMemWarnPct), varFloat(t, "mem_fail_pct", defaultMemFailPct)),
		checkFree("snmp.storage", "storage", d.Storage, varFloat(t, "storage_warn_pct", defaultStorageWarnPct), varFloat(t, "storage_fail_pct", defaultStorageFailPct)),
		checkHealth(d, varFloat(t, "temp_warn_c", defaultTempWarnC), varFloat(t, "temp_fail_c", defaultTempFailC)),
		checkInterfaceErrors(d, varFloat(t, "if_error_warn_pct", defaultIfErrorWarnPct)),
		netcheck.BGP("snmp.bgp", d.routing().BGP),
		netcheck.OSPF("snmp.ospf", d.routing().OSPF),
		netcheck.LAGs("snmp.bonds", d.Bonds),
	}
	if d.Firmware != nil {
		out = append(out, checkFirmware(d))
	}
	out = append(out, timesync.Check("snmp", d.NTP, timesync.OptionsFrom(t.Vars))...)
	for i := range out {
		out[i].Module, out[i].Target = "snmp", t.Name
	}
	return out, nil
}

func result(id string, s module.Status, msg string, details map[string]any) module.CheckResult {
	return module.CheckResult{ID: id, Status: s, Message: msg, Details: details}
}

func checkCPU(d *device, warn, fail float64) module.CheckResult {
	const id = "snmp.cpu"
	if d.CPU == nil {
		return result(id, module.StatusSkip, "the agent reports no CPU load (HOST-RESOURCES-MIB)", nil)
	}
	l := float64(d.CPU.LoadPct)
	msg := fmt.Sprintf("CPU load %d%%", d.CPU.LoadPct)
	det := map[string]any{"load_pct": d.CPU.LoadPct, "cpu_count": d.CPU.Count}
	switch {
	case l >= fail:
		return result(id, module.StatusFail, msg, det)
	case l >= warn:
		return result(id, module.StatusWarn, msg, det)
	}
	return result(id, module.StatusPass, msg, det)
}

func checkFree(id, what string, c *capacity, warn, fail float64) module.CheckResult {
	pct := c.FreePct()
	if pct < 0 {
		return result(id, module.StatusSkip, "the agent reports no "+what+" size (HOST-RESOURCES-MIB)", nil)
	}
	msg := fmt.Sprintf("%.1f%% %s free (%s of %s)", pct, what, human(c.FreeBytes), human(c.TotalBytes))
	det := map[string]any{"free_pct": round1(pct), "free_bytes": c.FreeBytes, "total_bytes": c.TotalBytes}
	switch {
	case pct < fail:
		return result(id, module.StatusFail, msg, det)
	case pct < warn:
		return result(id, module.StatusWarn, msg, det)
	}
	return result(id, module.StatusPass, msg, det)
}

func checkHealth(d *device, warn, fail float64) module.CheckResult {
	const id = "snmp.health"
	if len(d.Health) == 0 {
		return result(id, module.StatusSkip, "the agent reports no sensors", nil)
	}
	status := module.StatusPass
	worse := func(s module.Status) {
		if rank(s) > rank(status) {
			status = s
		}
	}
	var notes []string
	for _, h := range d.Health {
		switch {
		case !h.OK:
			worse(module.StatusFail)
			notes = append(notes, fmt.Sprintf("%s %s", h.Name, firstNonEmpty(h.State, "fault")))
		case h.Unit == "C" && h.Value >= fail:
			worse(module.StatusFail)
			notes = append(notes, fmt.Sprintf("%s %.0fC", h.Name, h.Value))
		case h.Unit == "C" && h.Value >= warn:
			worse(module.StatusWarn)
			notes = append(notes, fmt.Sprintf("%s %.0fC", h.Name, h.Value))
		}
	}
	det := map[string]any{"sensors": len(d.Health)}
	if len(notes) == 0 {
		return result(id, status, fmt.Sprintf("%d sensors normal", len(d.Health)), det)
	}
	det["problems"] = notes
	return result(id, status, strings.Join(notes, ", "), det)
}

func checkFirmware(d *device) module.CheckResult {
	const id = "snmp.firmware"
	f := d.Firmware
	if f.Current == "" || f.Upgrade == "" {
		return result(id, module.StatusSkip, "no firmware upgrade information", nil)
	}
	det := map[string]any{"current": f.Current, "upgrade": f.Upgrade, "version": d.Version}
	if f.Current != f.Upgrade {
		return result(id, module.StatusWarn, fmt.Sprintf("firmware %s, %s %s ships %s", f.Current, d.OS, d.Version, f.Upgrade), det)
	}
	return result(id, module.StatusPass, "firmware "+f.Current+" is current", det)
}

// checkInterfaceErrors warns when an interface's in or out errors exceed
// a share of its packets since the counters started.
func checkInterfaceErrors(d *device, warnPct float64) module.CheckResult {
	const id = "snmp.interface-errors"
	var bad []string
	for _, i := range d.Interfaces {
		if i.Disabled {
			continue
		}
		errs, pkts := i.RxErrors+i.TxErrors, i.RxPackets+i.TxPackets
		if errs == 0 || pkts == 0 {
			continue
		}
		if pct := 100 * float64(errs) / float64(pkts); pct > warnPct {
			bad = append(bad, fmt.Sprintf("%s %d errors (%.2f%%)", i.Name, errs, pct))
		}
	}
	if len(bad) > 0 {
		return result(id, module.StatusWarn, strings.Join(bad, ", "), map[string]any{"interfaces": bad})
	}
	return result(id, module.StatusPass, fmt.Sprintf("%d interfaces under %.2g%% errors", len(d.Interfaces), warnPct), nil)
}

func rank(s module.Status) int {
	return map[module.Status]int{module.StatusPass: 0, module.StatusSkip: 1, module.StatusWarn: 2, module.StatusFail: 3, module.StatusError: 4}[s]
}

func round1(f float64) float64 { return float64(int64(f*10+0.5)) / 10 }

func human(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}

func (d *device) routing() *topology.Routing {
	if d.Routing == nil {
		return &topology.Routing{}
	}
	return d.Routing
}

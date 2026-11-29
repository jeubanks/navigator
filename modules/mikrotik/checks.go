package mikrotik

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/netcheck"
	"github.com/jeubanks/navigator/pkg/timesync"
	"github.com/jeubanks/navigator/pkg/topology"
)

// Check thresholds; targets override them through vars.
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
		checkFree("mikrotik.memory", "memory", d.Memory, varFloat(t, "mem_warn_pct", defaultMemWarnPct), varFloat(t, "mem_fail_pct", defaultMemFailPct)),
		checkFree("mikrotik.storage", "storage", d.Storage, varFloat(t, "storage_warn_pct", defaultStorageWarnPct), varFloat(t, "storage_fail_pct", defaultStorageFailPct)),
		checkHealth(d, varFloat(t, "temp_warn_c", defaultTempWarnC), varFloat(t, "temp_fail_c", defaultTempFailC)),
		checkFirmware(d),
		checkInterfaceErrors(d, varFloat(t, "if_error_warn_pct", defaultIfErrorWarnPct)),
		checkDiscoveryOnWAN(d),
		checkLoop(d),
		netcheck.BGP("mikrotik.bgp", d.routing().BGP),
		netcheck.OSPF("mikrotik.ospf", d.routing().OSPF),
		netcheck.LAGs("mikrotik.bonds", d.Bonds),
	}
	out = append(out, timesync.Check("mikrotik", d.NTP, timesync.OptionsFrom(t.Vars))...)
	for i := range out {
		out[i].Module, out[i].Target = "mikrotik", t.Name
	}
	return out, nil
}

func result(id string, s module.Status, msg string, details map[string]any) module.CheckResult {
	return module.CheckResult{ID: id, Status: s, Message: msg, Details: details}
}

func checkCPU(d *device, warn, fail float64) module.CheckResult {
	l := float64(d.CPU.LoadPct)
	msg := fmt.Sprintf("CPU load %d%%", d.CPU.LoadPct)
	det := map[string]any{"load_pct": d.CPU.LoadPct, "cpu_count": d.CPU.Count}
	switch {
	case l >= fail:
		return result("mikrotik.cpu", module.StatusFail, msg, det)
	case l >= warn:
		return result("mikrotik.cpu", module.StatusWarn, msg, det)
	}
	return result("mikrotik.cpu", module.StatusPass, msg, det)
}

func checkFree(id, what string, c capacity, warn, fail float64) module.CheckResult {
	pct := c.FreePct()
	if pct < 0 {
		return result(id, module.StatusSkip, what+" size unknown", nil)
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

// checkHealth looks at temperatures, and at PSU and fan states where the
// board reports them.
func checkHealth(d *device, warn, fail float64) module.CheckResult {
	const id = "mikrotik.health"
	if len(d.Health) == 0 {
		return result(id, module.StatusSkip, "no health sensors", nil)
	}
	status := module.StatusPass
	var notes []string
	worse := func(s module.Status) {
		if rank(s) > rank(status) {
			status = s
		}
	}
	for _, h := range d.Health {
		name := strings.ToLower(h.Name)
		switch {
		case strings.Contains(name, "temperature") || h.Unit == "C":
			v, err := strconv.ParseFloat(h.Value, 64)
			if err != nil {
				continue
			}
			if v >= fail {
				worse(module.StatusFail)
				notes = append(notes, fmt.Sprintf("%s %.0fC", h.Name, v))
			} else if v >= warn {
				worse(module.StatusWarn)
				notes = append(notes, fmt.Sprintf("%s %.0fC", h.Name, v))
			}
		case strings.HasSuffix(name, "-state") || strings.HasSuffix(name, "-status"):
			if v := strings.ToLower(h.Value); v != "ok" && v != "" {
				worse(module.StatusFail)
				notes = append(notes, h.Name+" "+h.Value)
			}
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
	const id = "mikrotik.firmware"
	f := d.Firmware
	if f == nil || f.Current == "" || f.Upgrade == "" {
		return result(id, module.StatusSkip, "no RouterBOARD firmware information", nil)
	}
	det := map[string]any{"current": f.Current, "upgrade": f.Upgrade, "routeros": d.Version}
	if f.Current != f.Upgrade {
		return result(id, module.StatusWarn, fmt.Sprintf("RouterBOARD firmware %s, RouterOS ships %s (upgrade with /system routerboard upgrade and a reboot)", f.Current, f.Upgrade), det)
	}
	return result(id, module.StatusPass, "RouterBOARD firmware "+f.Current+" matches RouterOS", det)
}

// checkInterfaceErrors warns when an interface's rx or tx errors exceed
// a share of its packets since boot.
func checkInterfaceErrors(d *device, warnPct float64) module.CheckResult {
	const id = "mikrotik.interface-errors"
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

// checkDiscoveryOnWAN warns when MNDP/LLDP/CDP run on a WAN interface,
// where they leak identity and version.
func checkDiscoveryOnWAN(d *device) module.CheckResult {
	const id = "mikrotik.discovery-on-wan"
	if d.Discovery == nil {
		return result(id, module.StatusSkip, "discovery settings unavailable", nil)
	}
	wan := d.InterfaceLists["WAN"]
	if len(wan) == 0 {
		return result(id, module.StatusPass, "no WAN interface list", map[string]any{"interface_list": d.Discovery.InterfaceList})
	}
	list := d.Discovery.InterfaceList
	var exposed []string
	switch list {
	case "all", "WAN":
		exposed = wan
	case "none", "":
	default:
		for _, w := range wan {
			if slices.Contains(d.InterfaceLists[list], w) {
				exposed = append(exposed, w)
			}
		}
	}
	det := map[string]any{"interface_list": list, "wan": wan}
	if len(exposed) > 0 {
		det["exposed"] = exposed
		return result(id, module.StatusWarn, fmt.Sprintf("neighbour discovery (list %q) runs on WAN interfaces %s", list, strings.Join(exposed, ", ")), det)
	}
	return result(id, module.StatusPass, fmt.Sprintf("neighbour discovery list %q excludes WAN", list), det)
}

// checkLoop fails when the device hears itself as a neighbour, or learns
// one of its own MACs on a port as a remote host.
func checkLoop(d *device) module.CheckResult {
	const id = "mikrotik.loop"
	own := map[string]bool{}
	for _, m := range d.macs {
		own[m] = true
	}
	var hits []string
	for _, n := range d.Neighbors {
		if (n.Identity != "" && n.Identity == d.Identity && own[n.MAC]) || (n.MAC != "" && own[n.MAC]) {
			hits = append(hits, fmt.Sprintf("hears itself on %s", n.LocalInterface))
		}
	}
	for _, e := range d.FDB {
		if !e.Local && own[e.MAC] && !isBridgeOrSelf(d, e) {
			hits = append(hits, fmt.Sprintf("own MAC %s learned on %s", e.MAC, e.Interface))
		}
	}
	if len(hits) > 0 {
		return result(id, module.StatusFail, strings.Join(hits, "; ")+" (possible L2 loop)", map[string]any{"evidence": hits})
	}
	return result(id, module.StatusPass, "no sign of a loop", nil)
}

// isBridgeOrSelf skips entries for a port's own MAC learned on that port
// (seen with some hardware-offloaded bridges).
func isBridgeOrSelf(d *device, e topology.FDBEntry) bool {
	for _, i := range d.Interfaces {
		if i.Name == e.Interface && i.MAC == e.MAC {
			return true
		}
	}
	return false
}

func rank(s module.Status) int {
	return slices.Index([]module.Status{module.StatusPass, module.StatusSkip, module.StatusWarn, module.StatusFail, module.StatusError}, s)
}

func round1(f float64) float64 { return float64(int64(f*10+0.5)) / 10 }

func human(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%dB", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f%ciB", float64(b)/float64(div), "KMGTPE"[exp])
}

// routing returns the routing state, empty when there is none.
func (d *device) routing() *topology.Routing {
	if d.Routing == nil {
		return &topology.Routing{}
	}
	return d.Routing
}

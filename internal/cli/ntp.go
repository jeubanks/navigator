package cli

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jeubanks/navigator/pkg/engine"
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/output"
	"github.com/jeubanks/navigator/pkg/timesync"
)

// ntpStatus returns the time sync status a module's sync check carries.
func ntpStatus(r engine.Result) *timesync.Status {
	for _, c := range r.Checks {
		if !strings.HasSuffix(c.ID, timesync.SuffixSync) {
			continue
		}
		if st, ok := c.Details[timesync.DetailKey].(*timesync.Status); ok {
			return st
		}
	}
	return nil
}

// ntpFleet runs the time checks across targets (clock skew, differing or
// unreachable time sources) over a check run's results. It returns nil
// when no target reported time data.
func (o *options) ntpFleet(results []engine.Result, targets []inventory.Target) *engine.Result {
	byName := map[string]inventory.Target{}
	for _, t := range targets {
		byName[t.Name] = t
	}
	var members []timesync.Member
	seen := map[string]bool{}
	for _, r := range results {
		st := ntpStatus(r)
		if st == nil || seen[r.Target] {
			continue
		}
		seen[r.Target] = true
		t := byName[r.Target]
		// One device read two ways (SSH and SNMP) has one clock; a port
		// set on the target tells forwarded or test hosts apart.
		device := t.Address
		if t.Port != 0 {
			device = fmt.Sprintf("%s:%d", t.Address, t.Port)
		}
		members = append(members, timesync.Member{
			Target: r.Target, Names: []string{t.Address}, Device: device, Status: st,
			SkewWarnMS: varMS(t.Vars, "ntp_skew_warn_ms"), SkewFailMS: varMS(t.Vars, "ntp_skew_fail_ms"),
		})
	}
	if len(members) == 0 {
		return nil
	}
	label := "default"
	if sc, err := o.currentScope(); err == nil {
		label = sc.Label()
	}
	checks := timesync.Fleet(members, label)
	if len(checks) == 0 {
		return nil
	}
	return &engine.Result{Target: "ntp:" + label, Module: timesync.FleetModule, Checks: checks}
}

func varMS(vars map[string]any, key string) float64 {
	switch v := vars[key].(type) {
	case float64:
		return v
	case int:
		return float64(v)
	}
	return 0
}

func newNTPCmd(o *options) *cobra.Command {
	rf := &runFlags{}
	cmd := &cobra.Command{
		Use:     "ntp",
		Aliases: []string{"time"},
		Short:   "Check time synchronization on every target, and the clocks against each other",
		Long: `ntp runs the checks of nav check and keeps the time ones: per target,
whether an NTP client runs and is synchronized, its offset, stratum and
sources (<module>.ntp, <module>.ntp-sources, and <module>.ntp-servers
against vars.ntp_servers); across targets, clocks that sit apart from the
others (ntp.skew), nav's own clock when it is the odd one out
(ntp.controller-clock), targets that follow different time sources
(ntp.source-mismatch) and sources that some or all targets cannot reach
(ntp.source-reachability).

Linux hosts are read with chronyc, timedatectl or ntpq, RouterOS from
/system ntp client and /system clock, and SNMP agents from the NTPv4-MIB
and hrSystemDate. nav reads each clock between two readings of its own,
so the skew is known to within half the round trip (and one second for
clocks that print whole seconds). nav check runs the same checks.

The table shows one row per target; -o json or yaml gives every check
with the full status. Exit code 2 when a check fails.`,
		Example: `  nav ntp
  nav ntp -g lab
  nav ntp -t navdev -o json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			results, targets, err := o.runEngine(cmd, rf, engine.OpCheck)
			if err != nil {
				return err
			}
			var kept []engine.Result
			for _, r := range results {
				if r.Error != "" {
					kept = append(kept, r)
					continue
				}
				var cs []module.CheckResult
				for _, c := range r.Checks {
					if isNTPCheck(c.ID) {
						cs = append(cs, c)
					}
				}
				if len(cs) > 0 {
					r.Checks = cs
					kept = append(kept, r)
				}
			}
			fleet := o.ntpFleet(kept, targets)
			if fleet != nil {
				kept = append(kept, *fleet)
			}
			if kept == nil {
				kept = []engine.Result{}
			}
			if err := o.render(cmd.OutOrStdout(), ntpTable(kept, fleet)); err != nil {
				return err
			}
			if engine.Failed(kept) {
				return errChecksFailed
			}
			return nil
		},
	}
	rf.register(cmd)
	return cmd
}

func isNTPCheck(id string) bool {
	return strings.HasSuffix(id, timesync.SuffixSync) || strings.HasSuffix(id, timesync.SuffixSources) ||
		strings.HasSuffix(id, timesync.SuffixServers) || strings.HasPrefix(id, timesync.FleetModule+".")
}

// ntpTable is one row per target and module: the client, its state, and
// the worst NTP finding about it; then the findings about the group.
func ntpTable(results []engine.Result, fleet *engine.Result) output.TableData {
	// Fleet findings about one target join its row.
	byTarget := map[string][]module.CheckResult{}
	var group []module.CheckResult
	if fleet != nil {
		for _, c := range fleet.Checks {
			if c.Target == fleet.Target || c.Target == "nav" {
				group = append(group, c)
				continue
			}
			byTarget[c.Target] = append(byTarget[c.Target], c)
		}
	}
	var rows [][]string
	for _, r := range results {
		if fleet != nil && r.Target == fleet.Target && r.Module == fleet.Module {
			continue
		}
		if r.Error != "" {
			rows = append(rows, []string{r.Target, dash(r.Module), "-", "-", "-", "-", "-", "-", string(module.StatusError), r.Error})
			continue
		}
		st := ntpStatus(r)
		checks := append(append([]module.CheckResult{}, r.Checks...), byTarget[r.Target]...)
		delete(byTarget, r.Target)
		worst, msg := worstCheck(checks)
		client, synced, stratum, ref, offset, skew := "-", "-", "-", "-", "-", "-"
		if st != nil {
			if st.Daemon != "" {
				client = st.Daemon
			}
			switch {
			case st.Enabled != nil && !*st.Enabled:
				synced = "off"
			case st.Synchronized != nil && *st.Synchronized:
				synced = "yes"
			case st.Synchronized != nil:
				synced = "no"
			}
			if st.Stratum > 0 && st.Stratum < 16 {
				stratum = strconv.Itoa(st.Stratum)
			}
			if st.Reference != "" {
				ref = st.Reference
			}
			if st.OffsetMS != nil {
				offset = timesync.FormatMS(*st.OffsetMS)
			}
		}
		for _, c := range checks {
			if c.ID == timesync.CheckSkew {
				if v, ok := c.Details["skew_ms"].(float64); ok {
					skew = timesync.FormatMS(v)
				}
			}
		}
		rows = append(rows, []string{r.Target, r.Module, client, synced, stratum, ref, offset, skew, string(worst), msg})
	}
	for _, c := range group {
		rows = append(rows, []string{c.Target, c.Module, "-", "-", "-", "-", "-", "-", string(c.Status), fmt.Sprintf("%s: %s", c.ID, c.Message)})
	}
	return output.TableData{
		Head: []string{"target", "module", "client", "synced", "stratum", "reference", "offset", "skew", "status", "finding"},
		Body: rows,
		Data: results,
	}
}

// worstCheck returns the worst status and its message (prefixed with the
// check ID when it is not a pass).
func worstCheck(cs []module.CheckResult) (module.Status, string) {
	order := map[module.Status]int{module.StatusSkip: 0, module.StatusPass: 1, module.StatusWarn: 2, module.StatusFail: 3, module.StatusError: 4}
	best := -1
	var st module.Status
	var msgs []string
	for _, c := range cs {
		n := order[c.Status]
		switch {
		case n > best:
			best, st, msgs = n, c.Status, []string{c.ID + ": " + c.Message}
		case n == best:
			msgs = append(msgs, c.ID+": "+c.Message)
		}
	}
	if st == module.StatusPass || st == module.StatusSkip {
		// Show the sync summary rather than every pass.
		for _, c := range cs {
			if strings.HasSuffix(c.ID, timesync.SuffixSync) {
				return st, c.Message
			}
		}
	}
	return st, strings.Join(msgs, "; ")
}

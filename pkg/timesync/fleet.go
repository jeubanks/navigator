package timesync

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"

	"github.com/jeubanks/navigator/pkg/module"
)

// Defaults for the checks across targets.
const (
	// DefaultSkewWarnMS and DefaultSkewFailMS bound how far a target's
	// clock may sit from the others, beyond what nav could measure.
	DefaultSkewWarnMS = 500.0
	DefaultSkewFailMS = 2000.0
	// medianMin is how many clock readings make a median worth trusting
	// over nav's own clock.
	medianMin = 3
)

// Fleet check IDs. They carry module "ntp".
const (
	CheckSkew            = "ntp.skew"
	CheckControllerClock = "ntp.controller-clock"
	CheckSourceMismatch  = "ntp.source-mismatch"
	CheckSourceReach     = "ntp.source-reachability"
	FleetModule          = "ntp"
)

// Member is one target's Status, with what identifies it as a time source
// for the others.
type Member struct {
	Target string
	// Names are the target's inventory address and any other names it
	// answers to (hostname, identity), so a target that syncs from another
	// target is followed to that target's own sources.
	Names []string
	// Device identifies the machine: targets with the same Device (one
	// switch read over SSH and over SNMP) are one clock. Empty uses
	// Target.
	Device string
	Status *Status
	// SkewWarnMS and SkewFailMS are this target's thresholds; zero takes
	// the defaults.
	SkewWarnMS, SkewFailMS float64
}

// Fleet looks across targets: clocks that sit apart from the rest, nav's
// own clock when it is the odd one out, targets that follow different
// time sources, and sources some or all targets cannot reach. scope names
// the group in results that are about no single target ("ntp:<scope>").
func Fleet(members []Member, scope string) []module.CheckResult {
	var out []module.CheckResult
	out = append(out, skews(members)...)
	group := "ntp:" + scope
	var live []Member
	for _, m := range members {
		if m.Status != nil && m.Status.Daemon != "" && !m.Status.Unknown() && (m.Status.Enabled == nil || *m.Status.Enabled) {
			live = append(live, m)
		}
	}
	if len(live) >= 2 {
		out = append(out, mismatch(live, members, group), reachability(live, group))
	}
	return out
}

func skews(members []Member) []module.CheckResult {
	var clocked []Member
	for _, m := range members {
		if m.Status != nil && m.Status.Clock != nil {
			clocked = append(clocked, m)
		}
	}
	if len(clocked) == 0 {
		return nil
	}
	ref, refName, refUnc, refTarget := reference(clocked)
	var out []module.CheckResult
	// nav's own clock is off when the reference sits beyond the warn
	// threshold plus what nav could measure.
	if refName != navClock {
		if excess := math.Abs(ref) - refUnc; excess > DefaultSkewWarnMS {
			dir := "ahead of"
			if ref > 0 {
				dir = "behind"
			}
			out = append(out, module.CheckResult{
				ID: CheckControllerClock, Module: FleetModule, Target: "nav", Status: module.StatusWarn,
				Message: fmt.Sprintf("nav's own clock is %s %s %s; target clocks are compared with that instead, but sync this machine's clock",
					absMS(ref), dir, refName),
				Details: map[string]any{"reference_skew_ms": ref, "reference": refName},
			})
		}
	}
	for _, m := range clocked {
		c := m.Status.Clock
		warn, fail := m.SkewWarnMS, m.SkewFailMS
		if warn == 0 {
			warn = DefaultSkewWarnMS
		}
		if fail == 0 {
			fail = DefaultSkewFailMS
		}
		dev := c.SkewMS - ref
		unc := round3(c.UncertaintyMS + refUnc)
		excess := math.Abs(dev) - unc
		r := module.CheckResult{
			ID: CheckSkew, Module: FleetModule, Target: m.Target, Status: module.StatusPass,
			Details: map[string]any{"skew_ms": dev, "skew_vs_nav_ms": c.SkewMS, "uncertainty_ms": unc, "reference": refName},
		}
		where := "ahead of"
		if dev < 0 {
			where = "behind"
		}
		desc := fmt.Sprintf("clock %s %s %s, ±%s", absMS(dev), where, refName, absMS(unc))
		switch {
		case fail > 0 && excess >= fail:
			r.Status = module.StatusFail
		case warn > 0 && excess >= warn:
			r.Status = module.StatusWarn
		}
		if r.Status == module.StatusPass && excess <= 0 {
			desc = fmt.Sprintf("clock matches %s within the ±%s nav can measure", refName, absMS(unc))
		}
		if m.Target == refTarget {
			desc = "NTP-synchronized: the clock the others are compared with"
		}
		r.Message = desc
		out = append(out, r)
	}
	return out
}

const navClock = "nav's clock"

// reference picks what target clocks are compared with, as an offset from
// nav's clock: the targets whose NTP client is synchronized, else the
// median of at least three clocks, else nav's own clock. Targets that share
// an address (one switch read over SSH and SNMP) count once.
func reference(clocked []Member) (ref float64, name string, unc float64, self string) {
	seen := map[string]bool{}
	var all, synced []Member
	for _, m := range clocked {
		key := m.Target
		if m.Device != "" {
			key = NormalizeHost(m.Device)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		all = append(all, m)
		if st := m.Status; st.Synchronized != nil && *st.Synchronized {
			synced = append(synced, m)
		}
	}
	pick := func(ms []Member) (float64, float64) {
		vals := make([]float64, len(ms))
		uncs := make([]float64, len(ms))
		for i, m := range ms {
			vals[i], uncs[i] = m.Status.Clock.SkewMS, m.Status.Clock.UncertaintyMS
		}
		return median(vals), median(uncs)
	}
	switch {
	case len(synced) == 1:
		ref, unc = pick(synced)
		return ref, synced[0].Target + " (NTP-synchronized)", unc, synced[0].Target
	case len(synced) > 1:
		ref, unc = pick(synced)
		return ref, fmt.Sprintf("the median of %d NTP-synchronized targets", len(synced)), unc, ""
	case len(all) >= medianMin:
		ref, unc = pick(all)
		return ref, fmt.Sprintf("the median of %d targets", len(all)), unc, ""
	}
	return 0, navClock, 0, ""
}

func median(v []float64) float64 {
	s := slices.Clone(v)
	sort.Float64s(s)
	n := len(s)
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}

// localAliases are configured names that mean something different on
// every host, so the sources they resolve to stand in for them.
var localAliases = map[string]bool{"_gateway": true}

// entries are the time sources a member names: its configured servers, or
// the source addresses for host-relative names or when nothing is
// configured.
func entries(st *Status) []string {
	var out []string
	useSources := len(st.Configured) == 0
	for _, c := range st.Configured {
		c = NormalizeHost(c)
		if localAliases[c] {
			useSources = true
			continue
		}
		out = append(out, c)
	}
	if useSources {
		for _, s := range st.Sources {
			out = append(out, NormalizeHost(s.Address))
		}
	}
	return uniqueSorted(out)
}

// upstream follows sources that are other targets to their own sources,
// so a host syncing from the core switch agrees with the switch. path holds
// the targets on the current chain only, to stop at cycles: sibling
// branches that reach the same target (sw1 and sw2 both syncing from the
// router) each resolve it in full.
func upstream(m Member, byName map[string]Member, path map[string]bool) []string {
	if path[m.Target] {
		return nil
	}
	path[m.Target] = true
	defer delete(path, m.Target)
	var out []string
	for _, e := range entries(m.Status) {
		if other, ok := byName[e]; ok && other.Target != m.Target && other.Status != nil && other.Status.Daemon != "" {
			if up := upstream(other, byName, path); len(up) > 0 {
				out = append(out, up...)
				continue
			}
		}
		out = append(out, e)
	}
	return uniqueSorted(out)
}

func mismatch(live, all []Member, group string) module.CheckResult {
	byName := map[string]Member{}
	for _, m := range all {
		for _, n := range append([]string{m.Target}, m.Names...) {
			if n = NormalizeHost(n); n != "" {
				byName[n] = m
			}
		}
	}
	sets := map[string][]string{} // source list to targets
	for _, m := range live {
		key := strings.Join(upstream(m, byName, map[string]bool{}), ", ")
		if key == "" {
			key = "(none)"
		}
		sets[key] = append(sets[key], m.Target)
	}
	r := module.CheckResult{ID: CheckSourceMismatch, Module: FleetModule, Target: group, Status: module.StatusPass}
	keys := make([]string, 0, len(sets))
	for k := range sets {
		keys = append(keys, k)
	}
	// Largest group first: it is most likely the intended setup.
	sort.Slice(keys, func(i, j int) bool {
		if len(sets[keys[i]]) != len(sets[keys[j]]) {
			return len(sets[keys[i]]) > len(sets[keys[j]])
		}
		return keys[i] < keys[j]
	})
	groups := map[string]any{}
	for _, k := range keys {
		groups[k] = sets[k]
	}
	r.Details = map[string]any{"source_sets": groups}
	if len(keys) == 1 {
		r.Message = fmt.Sprintf("%d targets follow the same time sources: %s", len(live), keys[0])
		return r
	}
	r.Status = module.StatusWarn
	parts := make([]string, len(keys))
	for i, k := range keys {
		verb := "use"
		if len(sets[k]) == 1 {
			verb = "uses"
		}
		parts[i] = fmt.Sprintf("%s %s %s", listTargets(sets[k]), verb, k)
	}
	r.Message = fmt.Sprintf("targets follow %d different sets of time sources: %s", len(keys), strings.Join(parts, "; "))
	return r
}

func listTargets(ts []string) string {
	sort.Strings(ts)
	if len(ts) > 4 {
		return fmt.Sprintf("%s and %d more", strings.Join(ts[:3], ", "), len(ts)-3)
	}
	return strings.Join(ts, ", ")
}

func reachability(live []Member, group string) module.CheckResult {
	type seen struct{ ok, bad []string }
	by := map[string]*seen{}
	for _, m := range live {
		for _, s := range m.Status.Sources {
			a := NormalizeHost(s.Address)
			if a == "" {
				continue
			}
			x := by[a]
			if x == nil {
				x = &seen{}
				by[a] = x
			}
			if s.Reachable {
				x.ok = append(x.ok, m.Target)
			} else {
				x.bad = append(x.bad, m.Target)
			}
		}
	}
	addrs := make([]string, 0, len(by))
	for a := range by {
		addrs = append(addrs, a)
	}
	sort.Strings(addrs)
	r := module.CheckResult{ID: CheckSourceReach, Module: FleetModule, Target: group, Status: module.StatusPass}
	var problems []string
	down := map[string]any{}
	partial := map[string]any{}
	for _, a := range addrs {
		x := by[a]
		switch {
		case len(x.bad) >= 2 && len(x.ok) == 0:
			problems = append(problems, fmt.Sprintf("%s answers none of the %d targets that use it (server down, or blocked near it)", a, len(x.bad)))
			down[a] = x.bad
		case len(x.bad) > 0 && len(x.ok) > 0:
			problems = append(problems, fmt.Sprintf("%s answers %s but not %s (check routing and firewalls from %s)", a, listTargets(x.ok), listTargets(x.bad), listTargets(x.bad)))
			partial[a] = map[string]any{"reachable_from": x.ok, "unreachable_from": x.bad}
		}
	}
	if len(problems) == 0 {
		r.Message = fmt.Sprintf("every polled source answers every target that uses it (%d sources)", len(addrs))
		if len(addrs) == 0 {
			r.Status, r.Message = module.StatusSkip, "no per-source state to compare"
		}
		return r
	}
	r.Status = module.StatusWarn
	r.Message = strings.Join(problems, "; ")
	r.Details = map[string]any{"down": down, "partial": partial}
	return r
}

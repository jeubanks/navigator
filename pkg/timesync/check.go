package timesync

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"

	"github.com/jeubanks/navigator/pkg/module"
)

// Per-target check defaults; targets override them through vars.
const (
	DefaultOffsetWarnMS = 100.0  // ntp_offset_warn_ms
	DefaultOffsetFailMS = 1000.0 // ntp_offset_fail_ms
	DefaultMinSources   = 1      // ntp_min_sources
)

// Check IDs, after the module prefix ("linux.ntp", "mikrotik.ntp-sources").
const (
	SuffixSync    = ".ntp"
	SuffixSources = ".ntp-sources"
	SuffixServers = ".ntp-servers"
)

// Options are the per-target settings, read from vars by OptionsFrom.
type Options struct {
	// Off turns the NTP checks into skips (vars.ntp_check: false), for a
	// device whose clock does not matter or is set another way.
	Off          bool
	OffsetWarnMS float64
	OffsetFailMS float64
	// MaxStratum warns above this stratum; 0 turns it off.
	MaxStratum int
	// MinSources warns when fewer sources than this are reachable.
	MinSources int
	// Servers are the NTP servers the target must use (vars.ntp_servers).
	Servers []string
}

// OptionsFrom reads the ntp_* vars.
func OptionsFrom(vars map[string]any) Options {
	o := Options{
		OffsetWarnMS: num(vars, "ntp_offset_warn_ms", DefaultOffsetWarnMS),
		OffsetFailMS: num(vars, "ntp_offset_fail_ms", DefaultOffsetFailMS),
		MaxStratum:   int(num(vars, "ntp_max_stratum", 0)),
		MinSources:   int(num(vars, "ntp_min_sources", DefaultMinSources)),
		Servers:      strs(vars, "ntp_servers"),
	}
	if b, ok := vars["ntp_check"].(bool); ok && !b {
		o.Off = true
	}
	return o
}

func num(vars map[string]any, key string, def float64) float64 {
	switch v := vars[key].(type) {
	case float64:
		return v
	case int:
		return float64(v)
	case int64:
		return float64(v)
	}
	return def
}

func strs(vars map[string]any, key string) []string {
	switch v := vars[key].(type) {
	case []string:
		return v
	case []any:
		var out []string
		for _, x := range v {
			if s, ok := x.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		var out []string
		for _, s := range strings.Split(v, ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// DetailKey is the Details key of the sync check that holds the *Status,
// which Fleet reads back.
const DetailKey = "ntp"

// Check grades one target's Status. prefix is the module name, so the
// checks are <prefix>.ntp, <prefix>.ntp-sources and <prefix>.ntp-servers.
// The caller sets Module and Target.
func Check(prefix string, st *Status, o Options) []module.CheckResult {
	ids := []string{prefix + SuffixSync, prefix + SuffixSources, prefix + SuffixServers}
	if o.Off || st == nil {
		msg := "NTP checks off (vars.ntp_check: false)"
		if !o.Off {
			msg = "no NTP data"
		}
		out := make([]module.CheckResult, len(ids))
		for i, id := range ids {
			out[i] = module.CheckResult{ID: id, Status: module.StatusSkip, Message: msg}
		}
		if st != nil {
			out[0].Details = map[string]any{DetailKey: st}
		}
		return out
	}
	return []module.CheckResult{
		checkSync(ids[0], st, o),
		checkSources(ids[1], st, o),
		checkServers(ids[2], st, o),
	}
}

// Unknown reports whether nothing could be learned about the client, so
// the checks skip rather than fail.
func (s *Status) Unknown() bool {
	return s.Daemon == "" && s.Unavailable["daemon"] != ""
}

func checkSync(id string, st *Status, o Options) module.CheckResult {
	r := module.CheckResult{ID: id, Status: module.StatusPass, Details: map[string]any{DetailKey: st}}
	set := func(s module.Status) {
		if rank(s) > rank(r.Status) {
			r.Status = s
		}
	}
	var problems []string
	switch {
	case st.Unknown():
		r.Status, r.Message = module.StatusSkip, "cannot tell the NTP state: "+st.Unavailable["daemon"]
		return r
	case st.Enabled != nil && !*st.Enabled:
		r.Status, r.Message = module.StatusFail, "NTP client is turned off"
		switch st.Daemon {
		case DaemonRouterOS:
			r.Message += " (/system ntp client set enabled=yes servers=...)"
		case DaemonSNMP:
		default:
			r.Message = st.Daemon + " is running but NTP is turned off (timedatectl set-ntp true)"
		}
		return r
	case st.Daemon == "":
		r.Status, r.Message = module.StatusFail, "no NTP client is running (chronyd, systemd-timesyncd or ntpd)"
		return r
	}
	if len(st.Running) > 1 {
		set(module.StatusWarn)
		problems = append(problems, strings.Join(st.Running, " and ")+" are all running and will fight over the clock")
	}
	unsynced := st.Synchronized != nil && !*st.Synchronized || st.Leap == "unsynchronized" || st.Stratum >= 16
	if unsynced {
		set(module.StatusFail)
		why := st.Daemon + " is not synchronized"
		if n := reachable(st.Sources); len(st.Sources) > 0 && n == 0 {
			why += ": no source is reachable"
		} else if len(st.Sources) == 0 && len(st.Configured) == 0 {
			why += ": no servers configured"
		}
		problems = append([]string{why}, problems...)
	}
	// A running daemon whose state could not be read is not a pass: say
	// what failed.
	if !unsynced && st.Synchronized == nil && st.OffsetMS == nil && st.Stratum == 0 && st.Leap == "" {
		r.Status = module.StatusWarn
		r.Message = "cannot tell whether " + st.Daemon + " is synchronized"
		if why := unavailable(st, "clock"); why != "" {
			r.Message += ": " + why
		}
		return r
	}
	if st.OffsetMS != nil && !unsynced {
		off := math.Abs(*st.OffsetMS)
		r.Details["offset_ms"] = *st.OffsetMS
		switch {
		case o.OffsetFailMS > 0 && off >= o.OffsetFailMS:
			set(module.StatusFail)
			problems = append(problems, fmt.Sprintf("offset %s is over %s", FormatMS(*st.OffsetMS), FormatMS(o.OffsetFailMS)))
		case o.OffsetWarnMS > 0 && off >= o.OffsetWarnMS:
			set(module.StatusWarn)
			problems = append(problems, fmt.Sprintf("offset %s is over %s", FormatMS(*st.OffsetMS), FormatMS(o.OffsetWarnMS)))
		}
	}
	if o.MaxStratum > 0 && st.Stratum > o.MaxStratum && st.Stratum < 16 {
		set(module.StatusWarn)
		problems = append(problems, fmt.Sprintf("stratum %d is above %d", st.Stratum, o.MaxStratum))
	}
	summary := Summary(st)
	switch {
	case unsynced:
		r.Message = strings.Join(problems, "; ")
	case len(problems) > 0:
		r.Message = strings.Join(problems, "; ") + " (" + summary + ")"
	default:
		r.Message = summary
	}
	return r
}

// Summary is a one-line description of the sync state.
func Summary(st *Status) string {
	var b strings.Builder
	b.WriteString(st.Daemon)
	switch {
	case st.Synchronized != nil && *st.Synchronized:
		b.WriteString(" synchronized")
	case st.Synchronized != nil:
		b.WriteString(" not synchronized")
	}
	if st.Reference != "" && (st.Synchronized == nil || *st.Synchronized) {
		b.WriteString(" to " + st.Reference)
	}
	if st.Stratum > 0 && st.Stratum < 16 {
		fmt.Fprintf(&b, ", stratum %d", st.Stratum)
	}
	if st.OffsetMS != nil {
		b.WriteString(", offset " + FormatMS(*st.OffsetMS))
	}
	return strings.TrimSpace(b.String())
}

// FormatMS prints milliseconds in a unit people read at a glance:
// 0.000304 is "+304ns", -1.23 is "-1.2ms", 3500 is "+3.5s".
func FormatMS(v float64) string {
	sign := "+"
	if v < 0 {
		sign = "-"
	}
	a := math.Abs(v)
	switch {
	case a == 0:
		return "0ms"
	case a < 0.001:
		return fmt.Sprintf("%s%.0fns", sign, a*1e6)
	case a < 1:
		return fmt.Sprintf("%s%.0fµs", sign, a*1e3)
	case a < 1000:
		return fmt.Sprintf("%s%sms", sign, trim(a))
	default:
		return fmt.Sprintf("%s%ss", sign, trim(a/1000))
	}
}

func trim(f float64) string {
	s := fmt.Sprintf("%.1f", f)
	if f >= 100 {
		s = fmt.Sprintf("%.0f", f)
	}
	return strings.TrimSuffix(s, ".0")
}

func checkSources(id string, st *Status, o Options) module.CheckResult {
	r := module.CheckResult{ID: id, Status: module.StatusPass}
	switch {
	case st.Unknown():
		r.Status, r.Message = module.StatusSkip, "cannot tell the NTP state"
		return r
	case st.Enabled != nil && !*st.Enabled:
		r.Status, r.Message = module.StatusSkip, "NTP client is turned off"
		return r
	case st.Daemon == "":
		r.Status, r.Message = module.StatusSkip, "no NTP client running"
		return r
	}
	if len(st.Sources) == 0 {
		if why := unavailable(st, "clock", "tracking", "ntpq rv"); why != "" && len(st.Configured) == 0 {
			r.Status, r.Message = module.StatusSkip, "cannot read the NTP sources: "+why
			return r
		}
		if len(st.Configured) == 0 {
			r.Status, r.Message = module.StatusFail, "no NTP servers configured"
			return r
		}
		r.Status = module.StatusSkip
		r.Message = "per-source state not reported; configured: " + strings.Join(st.Configured, ", ")
		r.Details = map[string]any{"configured": st.Configured}
		return r
	}
	var unreach, bad []string
	for _, s := range st.Sources {
		switch {
		case !s.Reachable:
			unreach = append(unreach, s.label())
		case s.State == StateFalseticker:
			bad = append(bad, s.label()+" (falseticker)")
		}
	}
	n := reachable(st.Sources)
	r.Details = map[string]any{"sources": len(st.Sources), "reachable": n, "unreachable": unreach}
	var problems []string
	switch {
	case n == 0:
		r.Status = module.StatusFail
		problems = append(problems, fmt.Sprintf("none of %d sources reachable: %s", len(st.Sources), strings.Join(unreach, ", ")))
	case len(unreach) > 0:
		r.Status = module.StatusWarn
		problems = append(problems, fmt.Sprintf("%d of %d sources unreachable: %s", len(unreach), len(st.Sources), strings.Join(unreach, ", ")))
	}
	if len(bad) > 0 {
		if r.Status == module.StatusPass {
			r.Status = module.StatusWarn
		}
		problems = append(problems, strings.Join(bad, ", "))
	}
	if n > 0 && n < o.MinSources {
		if r.Status == module.StatusPass {
			r.Status = module.StatusWarn
		}
		problems = append(problems, fmt.Sprintf("%d reachable, vars.ntp_min_sources wants %d", n, o.MinSources))
	}
	if len(problems) > 0 {
		r.Message = strings.Join(problems, "; ")
		return r
	}
	r.Message = fmt.Sprintf("%d of %d sources reachable", n, len(st.Sources))
	if sel := selected(st.Sources); sel != "" {
		r.Message += ", following " + sel
	}
	return r
}

func (s Source) label() string {
	if s.Name != "" && s.Name != s.Address {
		return s.Name + " (" + s.Address + ")"
	}
	return s.Address
}

func reachable(ss []Source) int {
	n := 0
	for _, s := range ss {
		if s.Reachable {
			n++
		}
	}
	return n
}

func selected(ss []Source) string {
	for _, s := range ss {
		if s.State == StateSelected {
			return s.label()
		}
	}
	return ""
}

// Uses reports the normalized names and addresses the target configures or
// polls.
func (s *Status) Uses() []string {
	all := slices.Clone(s.Configured)
	for _, src := range s.Sources {
		all = append(all, src.Address, src.Name)
	}
	return uniqueSorted(all)
}

func checkServers(id string, st *Status, o Options) module.CheckResult {
	r := module.CheckResult{ID: id, Status: module.StatusPass}
	if len(o.Servers) == 0 {
		r.Status, r.Message = module.StatusSkip, "no expected servers (vars.ntp_servers)"
		return r
	}
	if st.Unknown() {
		r.Status, r.Message = module.StatusSkip, "cannot read the NTP configuration"
		return r
	}
	want := uniqueSorted(o.Servers)
	uses := st.Uses()
	var missing []string
	for _, w := range want {
		if !slices.Contains(uses, w) {
			missing = append(missing, w)
		}
	}
	// Extra: configured entries not expected. Sources are left out, since
	// a pool name resolves to addresses nobody lists.
	var extra []string
	for _, c := range uniqueSorted(st.Configured) {
		if !slices.Contains(want, c) && !matchesSource(c, want, st.Sources) {
			extra = append(extra, c)
		}
	}
	if len(st.Configured) == 0 {
		for _, s := range st.Sources {
			if a := NormalizeHost(s.Address); !slices.Contains(want, a) && !slices.Contains(want, NormalizeHost(s.Name)) {
				extra = append(extra, a)
			}
		}
	}
	r.Details = map[string]any{"expected": want, "missing": missing, "unexpected": extra}
	var problems []string
	if len(missing) == len(want) {
		r.Status = module.StatusFail
		problems = append(problems, "uses none of the expected servers ("+strings.Join(want, ", ")+")")
	} else if len(missing) > 0 {
		r.Status = module.StatusWarn
		problems = append(problems, "missing "+strings.Join(missing, ", "))
	}
	if len(extra) > 0 {
		if r.Status == module.StatusPass {
			r.Status = module.StatusWarn
		}
		problems = append(problems, "not on the list: "+strings.Join(extra, ", "))
	}
	if len(problems) > 0 {
		r.Message = strings.Join(problems, "; ")
		return r
	}
	r.Message = "uses the expected servers: " + strings.Join(want, ", ")
	return r
}

// matchesSource reports whether configured name c resolved to a source
// whose address is expected (a configured hostname, listed by address).
func matchesSource(c string, want []string, srcs []Source) bool {
	for _, s := range srcs {
		if NormalizeHost(s.Name) == c && slices.Contains(want, NormalizeHost(s.Address)) {
			return true
		}
	}
	return false
}

func rank(s module.Status) int {
	switch s {
	case module.StatusPass:
		return 0
	case module.StatusSkip:
		return 1
	case module.StatusWarn:
		return 2
	case module.StatusFail:
		return 3
	case module.StatusError:
		return 4
	}
	return 0
}

// absMS is FormatMS of the magnitude, without a sign.
func absMS(v float64) string { return strings.TrimPrefix(FormatMS(math.Abs(v)), "+") }

// unavailable joins the reasons in st.Unavailable, except the skipped
// keys, in key order.
func unavailable(st *Status, skip ...string) string {
	var keys []string
	for k := range st.Unavailable {
		if !slices.Contains(skip, k) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + ": " + st.Unavailable[k]
	}
	return strings.Join(parts, "; ")
}

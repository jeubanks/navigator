package drift

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/jeubanks/navigator/pkg/engine"
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/topology"
)

// Sections of a comparison.
const (
	SectionConfig = "config"
	SectionFacts  = "facts"
	SectionChecks = "checks"
	SectionMap    = "map"
)

// AllSections lists the sections in report order.
var AllSections = []string{SectionConfig, SectionFacts, SectionChecks, SectionMap}

// Kinds of change.
const (
	Added   = "added"
	Removed = "removed"
	Changed = "changed"
)

// Volatile are fact keys that change on their own (uptime, counters,
// usage) and say nothing about drift. Patterns without a dot match any
// one segment of a dotted key; patterns with a dot match the whole key.
// --all shows them.
// A segment's [item] label is ignored when matching, so "health" matches
// "health[fan1-speed]".
var Volatile = []string{
	"uptime*", "*_uptime*", "boot_time", "collected_at", "seen", "*_seen", "last_*",
	"rx_*", "tx_*", "stats", "*_packets", "*packets", "*errors", "*drops", "link_downs",
	"free_bytes", "avail_bytes", "used_bytes", "used_pct", "load_pct", "load*", "cpu_load", "mem_avail*", "mem_free*",
	"free_memory", "free_hdd_space", "health",
	"restart_count", "started_at", "finished_at", "pid", "memory_current", "memory_peak", "pids_current", "pressure_some_avg10",
	"sessions", "running_units", "services.running", "services.active", "time", "clock", "current", "timer",
	"*offset_ms", "frequency_ppm", "reach",
	// Learned tables: switches and routers relearn MACs and ARP entries
	// as hosts come and go, and the links in their facts are built from
	// them. Topology changes still show in the map section.
	"bridge_hosts", "fdb", "arp", "links.*",
}

// Options tune a comparison.
type Options struct {
	// Sections limits the comparison; empty means all.
	Sections []string
	// Ignore adds fact key patterns to leave out (same syntax as
	// Volatile).
	Ignore []string
	// All keeps volatile keys.
	All bool
	// Messages reports check message changes even when the status
	// stayed the same.
	Messages bool
}

// Change is one difference.
type Change struct {
	Section string `json:"section" yaml:"section"`
	Target  string `json:"target" yaml:"target"`
	Item    string `json:"item" yaml:"item"`
	Change  string `json:"change" yaml:"change"`
	Before  string `json:"before,omitempty" yaml:"before,omitempty"`
	After   string `json:"after,omitempty" yaml:"after,omitempty"`
}

// Report is the result of a comparison.
type Report struct {
	From string `json:"from" yaml:"from"`
	To   string `json:"to" yaml:"to"`
	// Compared lists the sections both sides had.
	Compared []string `json:"compared" yaml:"compared"`
	// Skipped lists sections one side did not capture.
	Skipped []string `json:"skipped,omitempty" yaml:"skipped,omitempty"`
	// Ignored counts volatile or ignored fact changes left out.
	Ignored int      `json:"ignored" yaml:"ignored"`
	Changes []Change `json:"changes" yaml:"changes"`
}

// Drifted reports whether anything changed.
func (r *Report) Drifted() bool { return len(r.Changes) > 0 }

// Compare reports what changed from a to b.
func Compare(a, b *State, o Options) *Report {
	r := &Report{Changes: []Change{}}
	want := func(s string) bool { return len(o.Sections) == 0 || slices.Contains(o.Sections, s) }
	for _, sec := range AllSections {
		if !want(sec) {
			continue
		}
		var have bool
		switch sec {
		case SectionConfig:
			have = a.Targets != nil && b.Targets != nil
			if have {
				r.Changes = append(r.Changes, compareConfig(a.Targets, b.Targets)...)
			}
		case SectionFacts:
			have = a.Facts != nil && b.Facts != nil
			if have {
				ch, ign := compareFacts(a.Facts, b.Facts, o)
				r.Changes = append(r.Changes, ch...)
				r.Ignored += ign
			}
		case SectionChecks:
			have = a.Checks != nil && b.Checks != nil
			if have {
				r.Changes = append(r.Changes, compareChecks(a.Checks, b.Checks, o)...)
			}
		case SectionMap:
			have = a.Maps != nil && b.Maps != nil
			if have {
				r.Changes = append(r.Changes, compareMaps(a.Maps, b.Maps)...)
			}
		}
		if have {
			r.Compared = append(r.Compared, sec)
		} else {
			r.Skipped = append(r.Skipped, sec)
		}
	}
	return r
}

// kv diffs two flat maps into changes.
func kv(section, target string, a, b map[string]string, keep func(string) bool) (out []Change, ignored int) {
	keys := map[string]bool{}
	for k := range a {
		keys[k] = true
	}
	for k := range b {
		keys[k] = true
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	slices.Sort(sorted)
	for _, k := range sorted {
		av, aok := a[k]
		bv, bok := b[k]
		if aok && bok && av == bv {
			continue
		}
		if keep != nil && !keep(k) {
			ignored++
			continue
		}
		c := Change{Section: section, Target: target, Item: k, Before: av, After: bv}
		switch {
		case !aok:
			c.Change = Added
		case !bok:
			c.Change = Removed
		default:
			c.Change = Changed
		}
		out = append(out, c)
	}
	return out, ignored
}

// flat turns any value into dotted keys, through JSON so structs and
// decoded files flatten the same way. Unlike nav collect's table view it
// keys list items by what they are, not where they are, so an item added
// to the front of a list does not change every key after it: objects by
// their name (or another identifying field, else their content), scalars
// by value.
func flat(v any) map[string]string {
	b, err := json.Marshal(v)
	if err != nil {
		return map[string]string{"": fmt.Sprint(v)}
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber() // 7206736, not 7.206736e+06
	var x any
	if err := dec.Decode(&x); err != nil {
		return map[string]string{"": string(b)}
	}
	out := map[string]string{}
	flatten(out, "", x)
	return out
}

// idFields identify a list item, in order of preference.
var idFields = []string{"name", "mountpoint", "id", "interface", "ifname", "dst", "address", "mac", "path"}

func flatten(out map[string]string, prefix string, v any) {
	join := func(k string) string {
		if prefix == "" {
			return k
		}
		return prefix + "." + k
	}
	switch x := v.(type) {
	case map[string]any:
		if len(x) == 0 && prefix != "" {
			out[prefix] = "-"
		}
		for k, e := range x {
			flatten(out, join(k), e)
		}
	case []any:
		if len(x) == 0 {
			out[prefix] = "-"
			return
		}
		for i, e := range x {
			label := itemLabel(e, i)
			key := prefix + "[" + label + "]"
			if _, dup := out[key]; dup || hasPrefix(out, key+".") {
				key = prefix + "[" + label + "#" + strconv.Itoa(i) + "]"
			}
			if isScalar(e) {
				out[key] = "present"
				continue
			}
			flatten(out, key, e)
		}
	case nil:
		out[prefix] = "-"
	default:
		out[prefix] = fmt.Sprint(x)
	}
}

func hasPrefix(m map[string]string, p string) bool {
	for k := range m {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

func isScalar(v any) bool {
	switch v.(type) {
	case map[string]any, []any:
		return false
	}
	return true
}

// itemLabel names a list item: a scalar by its value, an object by its
// first identifying field, else by a hash of its non-volatile content.
func itemLabel(v any, i int) string {
	switch x := v.(type) {
	case map[string]any:
		for _, f := range idFields {
			if s, ok := x[f]; ok && isScalar(s) && fmt.Sprint(s) != "" {
				return fmt.Sprint(s)
			}
		}
		stable := map[string]string{}
		flatten(stable, "", x)
		keys := make([]string, 0, len(stable))
		for k := range stable {
			if !matchAny(Volatile, k) {
				keys = append(keys, k)
			}
		}
		slices.Sort(keys)
		h := sha256.New()
		for _, k := range keys {
			_, _ = fmt.Fprintf(h, "%s=%s\n", k, stable[k])
		}
		return "~" + hex.EncodeToString(h.Sum(nil))[:8]
	case []any:
		return strconv.Itoa(i)
	default:
		return fmt.Sprint(x)
	}
}

func compareConfig(a, b []inventory.Target) []Change {
	index := func(ts []inventory.Target) map[string]map[string]string {
		m := map[string]map[string]string{}
		for _, t := range ts {
			t.Origins = nil
			m[t.Name] = flat(t)
			delete(m[t.Name], "name")
		}
		return m
	}
	am, bm := index(a), index(b)
	var out []Change
	for _, name := range unionKeys(am, bm) {
		at, aok := am[name]
		bt, bok := bm[name]
		switch {
		case !aok:
			out = append(out, Change{Section: SectionConfig, Target: name, Item: "target", Change: Added, After: summary(bt)})
		case !bok:
			out = append(out, Change{Section: SectionConfig, Target: name, Item: "target", Change: Removed, Before: summary(at)})
		default:
			ch, _ := kv(SectionConfig, name, at, bt, nil)
			out = append(out, ch...)
		}
	}
	return out
}

func summary(t map[string]string) string {
	var parts []string
	for _, k := range []string{"kind", "platform", "address", "transport"} {
		if v := t[k]; v != "" {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, " ")
}

// resultKey is how results pair up across two states.
func resultKey(r engine.Result) string { return r.Target + "\x00" + r.Module }

func compareFacts(a, b []engine.Result, o Options) (out []Change, ignored int) {
	ignore := o.Ignore
	if !o.All {
		ignore = append(slices.Clone(Volatile), ignore...)
	}
	keep := func(k string) bool { return !matchAny(ignore, k) }
	am, bm := byKey(a), byKey(b)
	for _, k := range unionKeys(am, bm) {
		ar, aok := am[k]
		br, bok := bm[k]
		target, mod := ar.Target, ar.Module
		if !aok {
			target, mod = br.Target, br.Module
		}
		item := func(key string) string {
			if mod == "" {
				return key
			}
			return mod + ":" + key
		}
		switch {
		case !aok:
			out = append(out, Change{Section: SectionFacts, Target: target, Item: item("*"), Change: Added, After: resultSummary(br)})
			continue
		case !bok:
			out = append(out, Change{Section: SectionFacts, Target: target, Item: item("*"), Change: Removed, Before: resultSummary(ar)})
			continue
		case ar.Error != "" || br.Error != "":
			// A side that could not read the target says nothing about
			// its facts: report the error, not every key as removed.
			if ar.Error != br.Error {
				out = append(out, Change{Section: SectionFacts, Target: target, Item: item("error"), Change: Changed, Before: dash(ar.Error), After: dash(br.Error)})
			}
			continue
		}
		ch, ign := kv(SectionFacts, target, factData(ar), factData(br), keep)
		for i := range ch {
			ch[i].Item = item(ch[i].Item)
		}
		out = append(out, ch...)
		ignored += ign
	}
	return out, ignored
}

func factData(r engine.Result) map[string]string {
	if r.Facts == nil {
		return map[string]string{}
	}
	return flat(r.Facts.Data)
}

func resultSummary(r engine.Result) string {
	if r.Error != "" {
		return "error: " + r.Error
	}
	if r.Facts != nil {
		return fmt.Sprintf("%d facts", len(factData(r)))
	}
	return fmt.Sprintf("%d checks", len(r.Checks))
}

func byKey(rs []engine.Result) map[string]engine.Result {
	m := map[string]engine.Result{}
	for _, r := range rs {
		m[resultKey(r)] = r
	}
	return m
}

func compareChecks(a, b []engine.Result, o Options) []Change {
	type check struct{ status, message, target, id string }
	index := func(rs []engine.Result) map[string]check {
		m := map[string]check{}
		for _, r := range rs {
			if r.Error != "" {
				m[r.Target+"\x00"+r.Module+"\x00(run)"] = check{status: "error", message: r.Error, target: r.Target, id: dash(r.Module) + ":(run)"}
			}
			for _, c := range r.Checks {
				m[c.Target+"\x00"+c.Module+"\x00"+c.ID] = check{status: string(c.Status), message: c.Message, target: c.Target, id: c.ID}
			}
		}
		return m
	}
	am, bm := index(a), index(b)
	var out []Change
	for _, k := range unionKeys(am, bm) {
		ac, aok := am[k]
		bc, bok := bm[k]
		switch {
		case !aok:
			out = append(out, Change{Section: SectionChecks, Target: bc.target, Item: bc.id, Change: Added, After: bc.status + ": " + bc.message})
		case !bok:
			out = append(out, Change{Section: SectionChecks, Target: ac.target, Item: ac.id, Change: Removed, Before: ac.status + ": " + ac.message})
		case ac.status != bc.status || (o.Messages && ac.message != bc.message):
			out = append(out, Change{Section: SectionChecks, Target: ac.target, Item: ac.id, Change: Changed, Before: ac.status + ": " + ac.message, After: bc.status + ": " + bc.message})
		}
	}
	return out
}

func compareMaps(a, b map[string]*topology.Snapshot) []Change {
	var out []Change
	for _, net := range unionKeys(a, b) {
		as, bs := a[net], b[net]
		if as == nil || bs == nil {
			// A network only one side mapped is not drift on its own.
			continue
		}
		out = append(out, CompareMaps(as, bs)...)
	}
	return out
}

// CompareMaps reports devices and links added, removed or changed between
// two snapshots. Target is "map:<network>" for links and the device label
// for devices.
func CompareMaps(a, b *topology.Snapshot) []Change {
	net := "map:" + networkName(b)
	dev := func(s *topology.Snapshot) map[string]topology.Device {
		m := map[string]topology.Device{}
		for _, d := range s.Devices {
			m[d.ID] = d
		}
		return m
	}
	ad, bd := dev(a), dev(b)
	var out []Change
	for _, id := range unionKeys(ad, bd) {
		x, xok := ad[id]
		y, yok := bd[id]
		switch {
		case !xok:
			out = append(out, Change{Section: SectionMap, Target: y.Label(), Item: "device", Change: Added, After: deviceSummary(y)})
		case !yok:
			out = append(out, Change{Section: SectionMap, Target: x.Label(), Item: "device", Change: Removed, Before: deviceSummary(x)})
		default:
			ch, _ := kv(SectionMap, y.Label(), deviceFields(x), deviceFields(y), nil)
			out = append(out, ch...)
		}
	}
	al, bl := links(a), links(b)
	for _, k := range unionKeys(al, bl) {
		x, xok := al[k]
		y, yok := bl[k]
		switch {
		case !xok:
			out = append(out, Change{Section: SectionMap, Target: net, Item: "link " + k, Change: Added, After: linkSummary(y)})
		case !yok:
			out = append(out, Change{Section: SectionMap, Target: net, Item: "link " + k, Change: Removed, Before: linkSummary(x)})
		case linkSummary(x) != linkSummary(y):
			out = append(out, Change{Section: SectionMap, Target: net, Item: "link " + k, Change: Changed, Before: linkSummary(x), After: linkSummary(y)})
		}
	}
	return out
}

func deviceFields(d topology.Device) map[string]string {
	m := map[string]string{
		"name": d.Name, "role": string(d.Role), "vendor": d.Vendor, "platform": d.Platform, "model": d.Model,
		"os": d.OS, "version": d.Version, "serial": d.Serial, "managed": fmt.Sprint(d.Managed),
		"addresses": strings.Join(sorted(d.Addresses), ", "),
	}
	for k, v := range m {
		if v == "" {
			delete(m, k)
		}
	}
	return m
}

func deviceSummary(d topology.Device) string {
	parts := []string{string(d.Role)}
	for _, s := range []string{d.Vendor, d.Model, d.Version} {
		if s != "" {
			parts = append(parts, s)
		}
	}
	if len(d.Addresses) > 0 {
		parts = append(parts, d.Addresses[0])
	}
	return strings.Join(parts, " ")
}

func links(s *topology.Snapshot) map[string]topology.Link {
	m := map[string]topology.Link{}
	for _, l := range s.Links {
		a, b := end(l.A), end(l.B)
		if b < a {
			a, b = b, a
		}
		m[a+" -- "+b] = l
	}
	return m
}

func end(e topology.Endpoint) string {
	d := cmp.Or(e.Device, e.MAC, e.Address, "?")
	if e.Interface != "" {
		return d + ":" + e.Interface
	}
	return d
}

func linkSummary(l topology.Link) string {
	s := string(l.Kind) + " " + string(l.Confidence)
	if len(l.VLANs) > 0 {
		v := make([]string, len(l.VLANs))
		for i, n := range l.VLANs {
			v[i] = fmt.Sprint(n)
		}
		s += " vlans " + strings.Join(v, ",")
	}
	return s
}

// matchAny reports whether key matches one of the patterns.
func matchAny(patterns []string, key string) bool {
	bare := stripLabels(key)
	segs := strings.Split(bare, ".")
	for _, p := range patterns {
		if strings.Contains(p, ".") {
			if ok, _ := path.Match(p, key); ok {
				return true
			}
			if ok, _ := path.Match(p, bare); ok {
				return true
			}
			continue
		}
		for _, s := range segs {
			if ok, _ := path.Match(p, s); ok {
				return true
			}
		}
	}
	return false
}

// stripLabels drops the [item] labels of a flattened key, which may
// themselves hold dots (addresses, unit names).
func stripLabels(key string) string {
	var b strings.Builder
	depth := 0
	for _, r := range key {
		switch {
		case r == '[':
			depth++
		case r == ']' && depth > 0:
			depth--
		case depth == 0:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func unionKeys[V any](a, b map[string]V) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range []map[string]V{a, b} {
		for k := range m {
			if !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	slices.Sort(out)
	return out
}

func sorted(s []string) []string {
	s = slices.Clone(s)
	slices.Sort(s)
	return s
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

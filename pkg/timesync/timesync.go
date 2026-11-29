// Package timesync is the vendor-neutral model of a device's time
// synchronization: which NTP client runs, whether it is synchronized, to
// what, how far off, and the clock reading nav took. The Linux, RouterOS
// and SNMP modules fill the same Status, so the per-target checks (Check)
// and the checks across targets (Fleet) work the same for every vendor.
package timesync

import (
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Daemons and agents a Status can come from.
const (
	DaemonChrony    = "chrony"
	DaemonTimesyncd = "systemd-timesyncd"
	DaemonNTPd      = "ntpd"
	DaemonRouterOS  = "routeros"
	DaemonSNMP      = "snmp" // NTPv4-MIB
)

// Source states, normalized from chronyc, ntpq and RouterOS.
const (
	StateSelected    = "selected"    // the source the clock follows
	StateCandidate   = "candidate"   // usable, combined or kept as backup
	StateOutlier     = "outlier"     // reachable but not used
	StateFalseticker = "falseticker" // disagrees with the other sources
	StateUnreachable = "unreachable" // no recent reply
	StateUnknown     = "unknown"
)

// Status is what one target reports about its time synchronization.
// Pointers are nil when the source does not say.
type Status struct {
	// Daemon is the NTP client in charge, or "" when none runs.
	Daemon string `json:"daemon" yaml:"daemon"`
	// Running lists every time daemon found active; more than one fight
	// over the clock.
	Running []string `json:"running,omitempty" yaml:"running,omitempty"`
	// Enabled is whether the NTP client is turned on.
	Enabled *bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	// Synchronized is whether the client says the clock is in sync.
	Synchronized *bool `json:"synchronized,omitempty" yaml:"synchronized,omitempty"`
	// Stratum of this clock (the reference's stratum plus one); 0 unknown.
	Stratum int `json:"stratum,omitempty" yaml:"stratum,omitempty"`
	// Reference is the server, peer or reference clock followed.
	Reference string `json:"reference,omitempty" yaml:"reference,omitempty"`
	// OffsetMS is the local clock minus the reference, in milliseconds.
	OffsetMS *float64 `json:"offset_ms,omitempty" yaml:"offset_ms,omitempty"`
	// Leap is normal, insert, delete or unsynchronized.
	Leap string `json:"leap,omitempty" yaml:"leap,omitempty"`
	// FrequencyPPM is the frequency correction the client applies.
	FrequencyPPM *float64 `json:"frequency_ppm,omitempty" yaml:"frequency_ppm,omitempty"`
	// Configured lists the servers, pools and peers in the configuration.
	Configured []string `json:"configured,omitempty" yaml:"configured,omitempty"`
	// Sources are the time sources the client polls.
	Sources []Source `json:"sources,omitempty" yaml:"sources,omitempty"`
	// Clock is nav's reading of the target's clock, when it took one.
	Clock *Clock `json:"clock,omitempty" yaml:"clock,omitempty"`
	// Timezone is the target's time zone name, when known.
	Timezone string `json:"timezone,omitempty" yaml:"timezone,omitempty"`
	// Unavailable says what could not be read, by item.
	Unavailable map[string]string `json:"unavailable,omitempty" yaml:"unavailable,omitempty"`
}

// Source is one time source a client polls.
type Source struct {
	Address string `json:"address" yaml:"address"`
	// Name is the configured name when it differs from Address.
	Name  string `json:"name,omitempty" yaml:"name,omitempty"`
	State string `json:"state" yaml:"state"`
	// Reachable is whether the last polls got answers.
	Reachable bool `json:"reachable" yaml:"reachable"`
	// Reach is the reachability register (eight polls, octal 377 = all).
	Reach    string   `json:"reach,omitempty" yaml:"reach,omitempty"`
	Stratum  int      `json:"stratum,omitempty" yaml:"stratum,omitempty"`
	OffsetMS *float64 `json:"offset_ms,omitempty" yaml:"offset_ms,omitempty"`
	// Mode is server, peer, pool or refclock.
	Mode string `json:"mode,omitempty" yaml:"mode,omitempty"`
}

// Clock compares the target's clock with the clock of the machine nav runs
// on. The target was read between two of nav's timestamps, so the reading
// is known to within half the round trip plus the target's resolution.
type Clock struct {
	// SkewMS is the target's clock minus nav's clock, in milliseconds.
	SkewMS float64 `json:"skew_ms" yaml:"skew_ms"`
	// UncertaintyMS bounds the error of SkewMS.
	UncertaintyMS float64 `json:"uncertainty_ms" yaml:"uncertainty_ms"`
	// ReadAt is nav's time at the middle of the round trip.
	ReadAt time.Time `json:"read_at" yaml:"read_at"`
}

// Measure builds a Clock from a target time read between nav's times
// before and after. resolution is the step of the target's clock (1s for a
// clock that prints whole seconds), added to the uncertainty.
func Measure(before, after, target time.Time, resolution time.Duration) *Clock {
	if after.Before(before) {
		before, after = after, before
	}
	rtt := after.Sub(before)
	mid := before.Add(rtt / 2)
	// A clock printing whole seconds is behind by up to one step.
	skew := target.Sub(mid) + resolution/2
	return &Clock{
		SkewMS:        round3(ms(skew)),
		UncertaintyMS: round3(ms(rtt/2 + resolution/2)),
		ReadAt:        mid.UTC(),
	}
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func round3(f float64) float64 { return math.Round(f*1000) / 1000 }

// Float returns a pointer to f, for the optional fields.
func Float(f float64) *float64 { return &f }

// Bool returns a pointer to b.
func Bool(b bool) *bool { return &b }

// ParseDurationMS reads the offsets and delays NTP tools print and returns
// milliseconds: "+1.035ms", "-403us", "512µs", "1.2s", "300ns",
// "-1min 3.5s", and RouterOS's "1ms234us". A bare number is taken in
// defaultUnit ("s" or "ms").
func ParseDurationMS(s, defaultUnit string) (float64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		if defaultUnit == "s" {
			return f * 1000, true
		}
		return f, true
	}
	sign := 1.0
	switch s[0] {
	case '-':
		sign, s = -1, s[1:]
	case '+':
		s = s[1:]
	}
	units := map[string]float64{
		"ns": 1e-6, "us": 1e-3, "µs": 1e-3, "μs": 1e-3, "ms": 1, "s": 1000, "sec": 1000,
		"m": 60000, "min": 60000, "h": 3600000, "d": 86400000, "w": 604800000,
	}
	total, seen := 0.0, false
	for s != "" {
		s = strings.TrimLeft(s, " ")
		i := 0
		for i < len(s) && (s[i] >= '0' && s[i] <= '9' || s[i] == '.') {
			i++
		}
		if i == 0 {
			return 0, false
		}
		n, err := strconv.ParseFloat(s[:i], 64)
		if err != nil {
			return 0, false
		}
		s = strings.TrimLeft(s[i:], " ")
		j := 0
		for j < len(s) && s[j] != ' ' && (s[j] < '0' || s[j] > '9') && s[j] != '.' {
			j++
		}
		u := strings.TrimSpace(s[:j])
		s = s[j:]
		mult, ok := units[u]
		if !ok {
			return 0, false
		}
		total += n * mult
		seen = true
	}
	return sign * total, seen
}

// NormalizeHost lowercases a server name or address and drops a trailing
// dot, brackets and a :123 port, so lists compare.
func NormalizeHost(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(s, ".")
	if strings.HasPrefix(s, "[") {
		if i := strings.Index(s, "]"); i > 0 {
			return s[1:i]
		}
	}
	if h, p, ok := strings.Cut(s, ":"); ok && !strings.Contains(p, ":") && p == "123" {
		return h
	}
	return s
}

// uniqueSorted returns the normalized, de-duplicated values of in.
func uniqueSorted(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s = NormalizeHost(s); s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

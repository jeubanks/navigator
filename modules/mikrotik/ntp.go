package mikrotik

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jeubanks/navigator/pkg/timesync"
)

// parseNTP builds the time sync status from /system/ntp/client and
// /system/clock. RouterOS v7 reports status (stopped, started, reached,
// timeset, synchronized), synced-server, synced-stratum and system-offset;
// v6's SNTP client reports last-update-from, last-update-before and
// last-adjustment.
func parseNTP(s *snapshot) *timesync.Status {
	st := &timesync.Status{Daemon: timesync.DaemonRouterOS, Running: []string{timesync.DaemonRouterOS}}
	st.Clock, st.Timezone = parseClock(s)
	rs, ok := s.data[pNTPClient]
	if !ok || len(rs) == 0 {
		st.Daemon, st.Running = "", nil
		why := s.unavailable[pNTPClient]
		if why == "" {
			why = "/system ntp client not readable"
		}
		st.Unavailable = map[string]string{"daemon": why}
		return st
	}
	c := rs[0]
	st.Enabled = timesync.Bool(c.bool("enabled"))
	for _, k := range []string{"servers", "server-dns-names", "primary-ntp", "secondary-ntp"} {
		for _, v := range c.list(k) {
			if v != "0.0.0.0" && v != "::" && !slices.Contains(st.Configured, v) {
				st.Configured = append(st.Configured, v)
			}
		}
	}
	for _, r := range s.data[pNTPServers] {
		if a := r["address"]; a != "" && !r.bool("disabled") && !slices.Contains(st.Configured, a) {
			st.Configured = append(st.Configured, a)
		}
	}
	if f, ok := ppm(c["freq-drift"]); ok {
		st.FrequencyPPM = timesync.Float(f)
	}
	if !*st.Enabled {
		st.Running = nil
		return st
	}
	status, v7 := c["status"]
	if v7 {
		synced := status == "synchronized"
		st.Synchronized = timesync.Bool(synced)
		if synced {
			st.Reference = c["synced-server"]
			if n, err := strconv.Atoi(c["synced-stratum"]); err == nil && n > 0 {
				st.Stratum = n + 1
			}
			if off, ok := offsetMS(c["system-offset"]); ok {
				st.OffsetMS = timesync.Float(off)
			}
			if st.Reference != "" {
				st.Sources = []timesync.Source{{
					Address: st.Reference, State: timesync.StateSelected, Reachable: true,
					Stratum: st.Stratum - 1, OffsetMS: st.OffsetMS, Mode: "server",
				}}
			}
		}
		return st
	}
	// v6 SNTP: a recent update from a server is the only sign of sync.
	// last-update-from stays set after the server stops answering, so
	// last-update-before (the update's age) must be within v6StaleAfter.
	// last-adjustment is the step the last update applied, not the
	// current offset, so it is not reported as OffsetMS.
	from := c["last-update-from"]
	if from == "" {
		from = c["active-server"]
	}
	if from == "" || from == "0.0.0.0" {
		st.Synchronized = timesync.Bool(false)
		return st
	}
	fresh := true
	if age := c["last-update-before"]; age != "" {
		fresh = time.Duration(parseUptime(age))*time.Second <= v6StaleAfter(c["poll-interval"])
	}
	st.Synchronized = timesync.Bool(fresh)
	src := timesync.Source{Address: from, State: timesync.StateSelected, Reachable: true, Mode: "server"}
	if fresh {
		st.Reference = from
	} else {
		src.State, src.Reachable = timesync.StateUnreachable, false
	}
	st.Sources = []timesync.Source{src}
	return st
}

// v6StaleAfter is how old the last SNTP update may be before the server
// counts as no longer answering: four poll intervals when RouterOS shows
// poll-interval, otherwise an hour.
func v6StaleAfter(poll string) time.Duration {
	if p := parseUptime(poll); p > 0 {
		return 4 * time.Duration(p) * time.Second
	}
	return time.Hour
}

// offsetMS reads system-offset: "-0.271" (ms),
// "-271us", "1ms234us". :serialize may write a duration as a time since
// the epoch ("1970-01-01 00:00:00.000271"), which loses the sign, so
// only the magnitude is kept then.
func offsetMS(v string) (float64, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if t, err := time.Parse("2006-01-02 15:04:05.999999999", v); err == nil {
		return float64(t.Sub(time.Unix(0, 0).UTC())) / float64(time.Millisecond), true
	}
	return timesync.ParseDurationMS(v, "ms")
}

func ppm(v string) (float64, bool) {
	v = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "PPM"))
	f, err := strconv.ParseFloat(v, 64)
	return f, err == nil
}

// parseClock reads /system/clock: date (2026-11-28, or nov/28/2026 before
// v7.10), time (20:34:38) and gmt-offset (-18000 seconds in v7, -05:00 in
// v6 print), which is the current offset including daylight saving. The
// clock prints whole seconds.
func parseClock(s *snapshot) (*timesync.Clock, string) {
	rs := s.data[pClock]
	if len(rs) == 0 || s.clockBefore.IsZero() {
		return nil, ""
	}
	r := rs[0]
	tz := r["time-zone-name"]
	off, ok := gmtOffset(r["gmt-offset"])
	if !ok {
		return nil, tz
	}
	var local time.Time
	var err error
	for _, layout := range []string{"2006-01-02 15:04:05", "Jan/02/2006 15:04:05"} {
		d := r["date"]
		if layout[0] == 'J' && len(d) > 0 {
			d = strings.ToUpper(d[:1]) + d[1:]
		}
		if local, err = time.Parse(layout, d+" "+r["time"]); err == nil {
			break
		}
	}
	if err != nil {
		return nil, tz
	}
	utc := local.Add(-time.Duration(off) * time.Second)
	return timesync.Measure(s.clockBefore, s.clockAfter, utc, time.Second), tz
}

// gmtOffset reads "-18000" or "-05:00" / "+05:30" as seconds east of UTC.
func gmtOffset(v string) (int, bool) {
	v = strings.TrimSpace(v)
	if n, err := strconv.Atoi(v); err == nil {
		return n, true
	}
	sign := 1
	switch {
	case strings.HasPrefix(v, "-"):
		sign, v = -1, v[1:]
	case strings.HasPrefix(v, "+"):
		v = v[1:]
	}
	h, m, ok := strings.Cut(v, ":")
	if !ok {
		return 0, false
	}
	hh, err1 := strconv.Atoi(h)
	mm, err2 := strconv.Atoi(m)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	return sign * (hh*3600 + mm*60), true
}

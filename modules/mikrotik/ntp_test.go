package mikrotik

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/timesync"
)

func ntpSnapshot(client record, clock record, at time.Time) *snapshot {
	s := &snapshot{data: map[string][]record{}, unavailable: map[string]string{}}
	if client != nil {
		s.data[pNTPClient] = []record{client}
	}
	if clock != nil {
		s.data[pClock] = []record{clock}
		s.clockBefore, s.clockAfter = at, at.Add(20*time.Millisecond)
	}
	return s
}

func TestParseNTPv7(t *testing.T) {
	// 20:34:38 New York time (UTC-5) is 01:34:38 UTC; nav read it 1.5s
	// earlier.
	at := time.Date(2026, 11, 29, 1, 34, 36, 990_000_000, time.UTC)
	st := parseNTP(ntpSnapshot(
		record{"enabled": "true", "mode": "unicast", "servers": "10.0.10.1,pool.ntp.org", "status": "synchronized",
			"synced-server": "10.0.10.1", "synced-stratum": "2", "system-offset": "-0.271", "freq-drift": "2.13"},
		record{"date": "2026-11-28", "time": "20:34:38", "gmt-offset": "-18000", "time-zone-name": "America/New_York"},
		at,
	))
	if st.Daemon != timesync.DaemonRouterOS || !*st.Enabled || !*st.Synchronized || st.Reference != "10.0.10.1" || st.Stratum != 3 {
		t.Fatalf("got %+v", st)
	}
	if *st.OffsetMS != -0.271 || *st.FrequencyPPM != 2.13 || len(st.Configured) != 2 || st.Timezone != "America/New_York" {
		t.Errorf("got %+v", st)
	}
	// Device 01:34:38 (+0.5s for whole seconds) minus nav's midpoint 01:34:37.000.
	if st.Clock == nil || math.Abs(st.Clock.SkewMS-1500) > 0.01 || math.Abs(st.Clock.UncertaintyMS-510) > 0.01 {
		t.Errorf("clock %+v", st.Clock)
	}
	if len(st.Sources) != 1 || st.Sources[0].State != timesync.StateSelected {
		t.Errorf("sources %+v", st.Sources)
	}

	// Enabled, no answer yet.
	st = parseNTP(ntpSnapshot(record{"enabled": "true", "servers": "192.0.2.1", "status": "started"}, nil, time.Time{}))
	if *st.Synchronized || st.Clock != nil {
		t.Errorf("started: %+v", st)
	}
	res := statusOf(timesync.Check("mikrotik", st, timesync.Options{}))
	if res["mikrotik.ntp"] != module.StatusFail || res["mikrotik.ntp-sources"] != module.StatusSkip {
		t.Errorf("started checks: %v", res)
	}
}

func TestParseNTPv6(t *testing.T) {
	at := time.Date(2026, 11, 28, 18, 0, 0, 0, time.UTC)
	st := parseNTP(ntpSnapshot(
		record{"enabled": "yes", "primary-ntp": "192.0.2.1", "secondary-ntp": "0.0.0.0", "server-dns-names": "",
			"mode": "unicast", "last-update-from": "192.0.2.1", "last-adjustment": "1ms234us"},
		record{"date": "nov/28/2026", "time": "18:00:00", "gmt-offset": "+00:00"},
		at,
	))
	// last-adjustment is the step last applied, not the current offset.
	if !*st.Synchronized || st.Reference != "192.0.2.1" || st.OffsetMS != nil || len(st.Configured) != 1 {
		t.Fatalf("got %+v", st)
	}
	if st.Clock == nil || math.Abs(st.Clock.SkewMS-490) > 0.01 {
		t.Errorf("clock %+v", st.Clock)
	}

	v6 := func(before, poll string) *timesync.Status {
		r := record{"enabled": "yes", "primary-ntp": "192.0.2.1", "mode": "unicast",
			"last-update-from": "192.0.2.1", "last-update-before": before, "last-adjustment": "1ms234us"}
		if poll != "" {
			r["poll-interval"] = poll
		}
		return parseNTP(ntpSnapshot(r, nil, time.Time{}))
	}
	for _, tc := range []struct {
		before, poll string
		synced       bool
	}{
		{"00:00:12", "", true},
		{"11m25s970ms", "", true},
		{"1w2d3h4m5s", "", false},       // last update over a week ago
		{"1h0m1s", "", false},           // just past the one-hour default
		{"00:50:00", "15m", true},       // within four polls of 15m
		{"01:01:00", "15m", false},      // past four polls
		{"00:05:00", "00:01:00", false}, // past four polls of 1m
	} {
		st := v6(tc.before, tc.poll)
		if *st.Synchronized != tc.synced || len(st.Sources) != 1 || st.Sources[0].Reachable != tc.synced {
			t.Errorf("last-update-before %q poll %q: synced %v sources %+v, want %v", tc.before, tc.poll, *st.Synchronized, st.Sources, tc.synced)
		}
		if !tc.synced && (st.Reference != "" || st.Sources[0].State != timesync.StateUnreachable) {
			t.Errorf("stale %q: %+v", tc.before, st)
		}
	}
	res := statusOf(timesync.Check("mikrotik", v6("2d00:00:00", ""), timesync.Options{}))
	if res["mikrotik.ntp"] != module.StatusFail || res["mikrotik.ntp-sources"] != module.StatusFail {
		t.Errorf("stale checks: %v", res)
	}
}

func statusOf(rs []module.CheckResult) map[string]module.Status {
	m := map[string]module.Status{}
	for _, r := range rs {
		m[r.ID] = r.Status
	}
	return m
}

// TestCheckNTPSwitch1 reads the switch1 recording: NTP client off.
func TestCheckNTPSwitch1(t *testing.T) {
	env, _ := sshEnv(t)
	checks, err := New().Check(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, c := range checks {
		if c.ID != "mikrotik.ntp" {
			continue
		}
		found = true
		if c.Status != module.StatusFail || c.Message != "NTP client is turned off (/system ntp client set enabled=yes servers=...)" {
			t.Errorf("%s %q", c.Status, c.Message)
		}
		st, _ := c.Details[timesync.DetailKey].(*timesync.Status)
		if st == nil || st.Clock == nil || st.Timezone != "America/New_York" {
			t.Errorf("status %+v", st)
		}
	}
	if !found {
		t.Error("no mikrotik.ntp check")
	}
}

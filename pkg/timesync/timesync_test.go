package timesync

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/jeubanks/navigator/pkg/module"
)

func TestParseDurationMS(t *testing.T) {
	for _, tc := range []struct {
		in   string
		unit string
		want float64
		ok   bool
	}{
		{"+1.035ms", "ms", 1.035, true},
		{"-403us", "ms", -0.403, true},
		{"512µs", "ms", 0.512, true},
		{"1.2s", "ms", 1200, true},
		{"300ns", "ms", 0.0003, true},
		{"-1min 3.5s", "ms", -63500, true},
		{"1ms234us", "ms", 1.234, true},
		{"0.123 ms", "ms", 0.123, true},
		{"-0.271", "ms", -0.271, true},
		{"0.5", "s", 500, true},
		{"", "ms", 0, false},
		{"fast", "ms", 0, false},
		{"3 parsecs", "ms", 0, false},
	} {
		got, ok := ParseDurationMS(tc.in, tc.unit)
		if ok != tc.ok || math.Abs(got-tc.want) > 1e-9 {
			t.Errorf("ParseDurationMS(%q) = %v, %v; want %v, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestMeasure(t *testing.T) {
	before := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	after := before.Add(100 * time.Millisecond)
	// The target printed a time 2s after nav's midpoint.
	c := Measure(before, after, before.Add(2050*time.Millisecond), time.Microsecond)
	if math.Abs(c.SkewMS-2000) > 0.01 || math.Abs(c.UncertaintyMS-50) > 0.01 {
		t.Errorf("got %+v", c)
	}
	// Whole seconds: the reading is half a step behind on average.
	c = Measure(before, after, before, time.Second)
	if math.Abs(c.SkewMS-450) > 0.01 || math.Abs(c.UncertaintyMS-550) > 0.01 {
		t.Errorf("whole seconds: got %+v", c)
	}
}

func TestFormatMS(t *testing.T) {
	for in, want := range map[float64]string{0: "0ms", 0.000304: "+304ns", -0.068: "-68µs", -1.23: "-1.2ms", 250: "+250ms", 3500: "+3.5s", -60100: "-60.1s"} {
		if got := FormatMS(in); got != want {
			t.Errorf("FormatMS(%v) = %q, want %q", in, got, want)
		}
	}
}

func synced(ref string, offset float64, srcs ...Source) *Status {
	return &Status{
		Daemon: DaemonChrony, Running: []string{DaemonChrony}, Synchronized: Bool(true), Stratum: 3,
		Reference: ref, OffsetMS: Float(offset), Leap: "normal", Sources: srcs,
	}
}

func src(addr string, ok bool) Source {
	s := Source{Address: addr, Reachable: ok, State: StateCandidate}
	if !ok {
		s.State = StateUnreachable
	}
	return s
}

func statuses(rs []module.CheckResult) map[string]module.CheckResult {
	m := map[string]module.CheckResult{}
	for _, r := range rs {
		m[r.ID] = r
	}
	return m
}

func TestCheck(t *testing.T) {
	for _, tc := range []struct {
		name string
		st   *Status
		vars map[string]any
		want map[string]module.Status
		msg  map[string]string
	}{
		{
			name: "healthy",
			st:   synced("10.0.0.1", 0.2, Source{Address: "10.0.0.1", Reachable: true, State: StateSelected}, src("10.0.0.2", true)),
			want: map[string]module.Status{"linux.ntp": module.StatusPass, "linux.ntp-sources": module.StatusPass, "linux.ntp-servers": module.StatusSkip},
			msg:  map[string]string{"linux.ntp": "chrony synchronized to 10.0.0.1, stratum 3, offset +200µs", "linux.ntp-sources": "2 of 2 sources reachable, following 10.0.0.1"},
		},
		{
			name: "daemon running, state unreadable",
			st: &Status{Daemon: DaemonChrony, Running: []string{DaemonChrony}, Unavailable: map[string]string{
				"tracking": "506 Cannot talk to daemon", "sources": "506 Cannot talk to daemon",
			}},
			want: map[string]module.Status{"linux.ntp": module.StatusWarn, "linux.ntp-sources": module.StatusSkip},
			msg: map[string]string{
				"linux.ntp":         "cannot tell whether chrony is synchronized: sources: 506 Cannot talk to daemon; tracking: 506 Cannot talk to daemon",
				"linux.ntp-sources": "cannot read the NTP sources: sources: 506 Cannot talk to daemon",
			},
		},
		{
			name: "offset over warn, one source down",
			st:   synced("10.0.0.1", -250, src("10.0.0.1", true), src("10.0.0.2", false)),
			want: map[string]module.Status{"linux.ntp": module.StatusWarn, "linux.ntp-sources": module.StatusWarn},
			msg:  map[string]string{"linux.ntp-sources": "1 of 2 sources unreachable: 10.0.0.2"},
		},
		{
			name: "offset over fail",
			st:   synced("10.0.0.1", 1500, src("10.0.0.1", true)),
			want: map[string]module.Status{"linux.ntp": module.StatusFail},
		},
		{
			name: "thresholds from vars",
			st:   synced("10.0.0.1", 20, src("10.0.0.1", true)),
			vars: map[string]any{"ntp_offset_warn_ms": 10, "ntp_max_stratum": 2, "ntp_min_sources": 2},
			want: map[string]module.Status{"linux.ntp": module.StatusWarn, "linux.ntp-sources": module.StatusWarn},
			msg: map[string]string{
				"linux.ntp":         "offset +20ms is over +10ms; stratum 3 is above 2 (chrony synchronized to 10.0.0.1, stratum 3, offset +20ms)",
				"linux.ntp-sources": "1 reachable, vars.ntp_min_sources wants 2",
			},
		},
		{
			name: "not synchronized",
			st:   &Status{Daemon: DaemonChrony, Synchronized: Bool(false), Leap: "unsynchronized", Sources: []Source{src("10.0.0.1", false)}},
			want: map[string]module.Status{"linux.ntp": module.StatusFail, "linux.ntp-sources": module.StatusFail},
			msg:  map[string]string{"linux.ntp": "chrony is not synchronized: no source is reachable"},
		},
		{
			name: "no daemon",
			st:   &Status{},
			want: map[string]module.Status{"linux.ntp": module.StatusFail, "linux.ntp-sources": module.StatusSkip},
		},
		{
			name: "two daemons",
			st:   &Status{Daemon: DaemonChrony, Running: []string{DaemonChrony, DaemonNTPd}, Synchronized: Bool(true), Reference: "x", Sources: []Source{src("x", true)}},
			want: map[string]module.Status{"linux.ntp": module.StatusWarn},
		},
		{
			name: "unknown",
			st:   &Status{Unavailable: map[string]string{"daemon": "no NTPv4-MIB"}},
			want: map[string]module.Status{"linux.ntp": module.StatusSkip, "linux.ntp-sources": module.StatusSkip},
		},
		{
			name: "checks off",
			st:   &Status{},
			vars: map[string]any{"ntp_check": false},
			want: map[string]module.Status{"linux.ntp": module.StatusSkip, "linux.ntp-sources": module.StatusSkip, "linux.ntp-servers": module.StatusSkip},
		},
		{
			name: "expected servers",
			st:   &Status{Daemon: DaemonChrony, Synchronized: Bool(true), Configured: []string{"ntp1.example.com", "pool.ntp.org"}, Sources: []Source{{Address: "192.0.2.1", Name: "ntp1.example.com", Reachable: true}}},
			vars: map[string]any{"ntp_servers": []any{"NTP1.example.com.", "ntp2.example.com"}},
			want: map[string]module.Status{"linux.ntp-servers": module.StatusWarn},
			msg:  map[string]string{"linux.ntp-servers": "missing ntp2.example.com; not on the list: pool.ntp.org"},
		},
		{
			name: "expected servers by address",
			st:   &Status{Daemon: DaemonChrony, Synchronized: Bool(true), Configured: []string{"_gateway"}, Sources: []Source{{Address: "10.0.10.1", Name: "_gateway", Reachable: true}}},
			vars: map[string]any{"ntp_servers": "10.0.10.1"},
			want: map[string]module.Status{"linux.ntp-servers": module.StatusPass},
		},
		{
			name: "wrong servers",
			st:   &Status{Daemon: DaemonChrony, Synchronized: Bool(true), Configured: []string{"pool.ntp.org"}},
			vars: map[string]any{"ntp_servers": []string{"10.0.0.1"}},
			want: map[string]module.Status{"linux.ntp-servers": module.StatusFail},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := statuses(Check("linux", tc.st, OptionsFrom(tc.vars)))
			if len(got) != 3 {
				t.Fatalf("got %d checks", len(got))
			}
			for id, want := range tc.want {
				if got[id].Status != want {
					t.Errorf("%s = %s, want %s: %s", id, got[id].Status, want, got[id].Message)
				}
			}
			for id, want := range tc.msg {
				if got[id].Message != want {
					t.Errorf("%s message = %q, want %q", id, got[id].Message, want)
				}
			}
			if got["linux.ntp"].Details[DetailKey] != tc.st {
				t.Error("sync check does not carry the status")
			}
		})
	}
}

func clocked(st *Status, skew, unc float64) *Status {
	st.Clock = &Clock{SkewMS: skew, UncertaintyMS: unc}
	return st
}

func TestFleetSkew(t *testing.T) {
	// One synchronized host is the reference; a switch with NTP off sits
	// a minute behind, and a second read of that switch (over SNMP, same
	// address) agrees.
	members := []Member{
		{Target: "navdev", Names: []string{"10.0.10.87"}, Status: clocked(synced("10.0.10.1", 0, src("10.0.10.1", true)), 30, 80)},
		{Target: "switch1", Names: []string{"10.0.10.2"}, Device: "10.0.10.2", Status: clocked(&Status{Daemon: DaemonRouterOS, Enabled: Bool(false)}, -60100, 500)},
		{Target: "switch1-snmp", Names: []string{"10.0.10.2"}, Device: "10.0.10.2", Status: clocked(&Status{Unavailable: map[string]string{"daemon": "x"}}, -60400, 500)},
	}
	got := map[string]module.CheckResult{}
	for _, r := range Fleet(members, "default") {
		got[r.Target+" "+r.ID] = r
	}
	if r := got["navdev ntp.skew"]; r.Status != module.StatusPass || !strings.Contains(r.Message, "the clock the others are compared with") {
		t.Errorf("navdev: %s %s", r.Status, r.Message)
	}
	if r := got["switch1 ntp.skew"]; r.Status != module.StatusFail || r.Message != "clock 60.1s behind navdev (NTP-synchronized), ±580ms" {
		t.Errorf("switch1: %s %q", r.Status, r.Message)
	}
	if r := got["switch1-snmp ntp.skew"]; r.Status != module.StatusFail {
		t.Errorf("switch1-snmp: %s %s", r.Status, r.Message)
	}
	if _, ok := got["nav ntp.controller-clock"]; ok {
		t.Error("nav's clock agrees with navdev")
	}
	// Only one live NTP client: nothing to compare sources with.
	if _, ok := got["ntp:default ntp.source-mismatch"]; ok {
		t.Error("source mismatch with one client")
	}
}

func TestFleetControllerClock(t *testing.T) {
	// Three unsynchronized clocks agree with each other, nav is 10s off:
	// the median is the reference, and nav's clock is flagged.
	var members []Member
	for i, name := range []string{"a", "b", "c"} {
		members = append(members, Member{Target: name, Names: []string{name}, Status: clocked(&Status{}, 10000+float64(i)*10, 50)})
	}
	var ctrl *module.CheckResult
	for _, r := range Fleet(members, "p/s") {
		if r.ID == CheckControllerClock {
			ctrl = &r
		}
		if r.ID == CheckSkew && r.Status != module.StatusPass {
			t.Errorf("%s: %s %s", r.Target, r.Status, r.Message)
		}
	}
	if ctrl == nil || ctrl.Status != module.StatusWarn || !strings.Contains(ctrl.Message, "10s behind the median of 3 targets") {
		t.Fatalf("controller clock: %+v", ctrl)
	}
}

func TestFleetSources(t *testing.T) {
	core := synced("pool.ntp.org", 0, src("203.0.113.5", true))
	core.Configured = []string{"pool.ntp.org"}
	// web1 follows the core switch, which follows the pool: same upstream.
	web1 := synced("10.0.0.1", 0, src("10.0.0.1", true))
	web1.Configured = []string{"10.0.0.1"}
	// web2 uses an old server that answers nobody.
	web2 := synced("10.0.0.1", 0, src("10.0.0.1", true), src("10.0.0.99", false))
	web2.Configured = []string{"10.0.0.1", "10.0.0.99"}
	// db uses its gateway, seen as its source address.
	db := synced("10.0.0.1", 0, Source{Address: "10.0.0.1", Reachable: false, State: StateUnreachable})
	db.Configured = []string{"_gateway"}
	web3 := synced("10.0.0.99", 0, src("10.0.0.99", false))
	web3.Configured = []string{"10.0.0.99"}
	members := []Member{
		{Target: "core", Names: []string{"10.0.0.1"}, Status: core},
		{Target: "web1", Names: []string{"10.0.0.11"}, Status: web1},
		{Target: "web2", Names: []string{"10.0.0.12"}, Status: web2},
		{Target: "web3", Names: []string{"10.0.0.13"}, Status: web3},
		{Target: "db", Names: []string{"10.0.0.20"}, Status: db},
	}
	got := map[string]module.CheckResult{}
	for _, r := range Fleet(members, "acme/hq") {
		got[r.ID] = r
	}
	mm := got[CheckSourceMismatch]
	if mm.Status != module.StatusWarn || mm.Target != "ntp:acme/hq" {
		t.Fatalf("mismatch: %+v", mm)
	}
	if want := "targets follow 3 different sets of time sources: core, db, web1 use pool.ntp.org; web3 uses 10.0.0.99; web2 uses 10.0.0.99, pool.ntp.org"; mm.Message != want {
		t.Errorf("mismatch message:\n got %q\nwant %q", mm.Message, want)
	}
	re := got[CheckSourceReach]
	if re.Status != module.StatusWarn {
		t.Fatalf("reachability: %+v", re)
	}
	for _, want := range []string{
		"10.0.0.1 answers web1, web2 but not db",
		"10.0.0.99 answers none of the 2 targets that use it",
	} {
		if !strings.Contains(re.Message, want) {
			t.Errorf("reachability %q lacks %q", re.Message, want)
		}
	}

	// Everyone agrees.
	members = members[:2]
	for _, r := range Fleet(members, "acme/hq") {
		if r.Status != module.StatusPass {
			t.Errorf("%s %s: %s %s", r.Target, r.ID, r.Status, r.Message)
		}
	}
}

func TestFleetSourcesDiamond(t *testing.T) {
	// The router follows the pool; sw1 and sw2 follow the router; host
	// follows both switches. Both branches reach the router, and each
	// resolves to the pool.
	router := synced("pool.ntp.org", 0, src("203.0.113.5", true))
	router.Configured = []string{"pool.ntp.org"}
	sw1 := synced("10.0.0.1", 0, src("10.0.0.1", true))
	sw1.Configured = []string{"10.0.0.1"}
	sw2 := synced("10.0.0.1", 0, src("10.0.0.1", true))
	sw2.Configured = []string{"10.0.0.1"}
	host := synced("10.0.0.2", 0, src("10.0.0.2", true), src("10.0.0.3", true))
	host.Configured = []string{"10.0.0.2", "10.0.0.3"}
	members := []Member{
		{Target: "router", Names: []string{"10.0.0.1"}, Status: router},
		{Target: "sw1", Names: []string{"10.0.0.2"}, Status: sw1},
		{Target: "sw2", Names: []string{"10.0.0.3"}, Status: sw2},
		{Target: "host", Names: []string{"10.0.0.20"}, Status: host},
	}
	for _, r := range Fleet(members, "lab") {
		if r.ID != CheckSourceMismatch {
			continue
		}
		if want := "4 targets follow the same time sources: pool.ntp.org"; r.Status != module.StatusPass || r.Message != want {
			t.Errorf("mismatch: %s %q, want pass %q", r.Status, r.Message, want)
		}
		return
	}
	t.Fatal("no source-mismatch result")
}

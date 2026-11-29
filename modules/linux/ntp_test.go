package linux

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/jeubanks/navigator/pkg/timesync"
)

func TestParseChrony(t *testing.T) {
	st := &timesync.Status{Unavailable: map[string]string{}}
	// rocky10 (navdev): 1.081µs slow of NTP time.
	parseChronyTracking("0A000A01,10.0.10.1,3,1795916147.635712626,0.000001081,0.000000133,0.000037223,14.436,-0.000,0.034,0.059014879,0.023461886,521.9,Normal\n", st)
	if !*st.Synchronized || st.Reference != "10.0.10.1" || st.Stratum != 3 || st.Leap != "normal" {
		t.Errorf("tracking: %+v", st)
	}
	if math.Abs(*st.OffsetMS+0.001081) > 1e-9 || *st.FrequencyPPM != 14.436 {
		t.Errorf("offset %v, freq %v", *st.OffsetMS, *st.FrequencyPPM)
	}

	// Never synchronized since start.
	st = &timesync.Status{Unavailable: map[string]string{}}
	parseChronyTracking("00000000,,0,0.000000000,0.000000000,0.000000000,0.000000000,0.000,0.000,0.000,1.000000000,1.000000000,0.0,Not synchronised\n", st)
	if *st.Synchronized || st.Leap != "unsynchronized" || st.OffsetMS != nil {
		t.Errorf("unsynced: %+v", st)
	}

	// "local stratum 10" with no upstream: serving a free-running clock.
	st = &timesync.Status{Unavailable: map[string]string{}}
	parseChronyTracking("7F7F0101,,10,1795916147.0,0.000000000,0.000000000,0.000000000,0.000,0.000,0.000,0.000000000,0.000000000,64.0,Normal\n", st)
	if *st.Synchronized || st.Reference == "" {
		t.Errorf("local: %+v", st)
	}

	srcs := parseChronySources("^,*,10.0.10.1,2,9,377,5,0.000000304,0.000000437,0.052945994\n^,?,192.0.2.9,0,6,0,-,0.0,0.0,0.0\n^,x,192.0.2.10,2,6,377,12,0.5,0.5,0.01\n=,+,192.0.2.11,3,6,17,40,-0.0001,-0.0001,0.002\n")
	if len(srcs) != 4 {
		t.Fatalf("sources: %+v", srcs)
	}
	want := []struct {
		state     string
		reachable bool
		mode      string
	}{
		{timesync.StateSelected, true, "server"},
		{timesync.StateUnreachable, false, "server"},
		{timesync.StateFalseticker, true, "server"},
		{timesync.StateCandidate, true, "peer"},
	}
	for i, w := range want {
		if s := srcs[i]; s.State != w.state || s.Reachable != w.reachable || s.Mode != w.mode {
			t.Errorf("source %d: %+v", i, s)
		}
	}
	if srcs[1].OffsetMS != nil || math.Abs(*srcs[0].OffsetMS-0.000304) > 1e-9 {
		t.Errorf("offsets: %v %v", srcs[0].OffsetMS, srcs[1].OffsetMS)
	}
}

func TestParseTimesyncStatus(t *testing.T) {
	st := &timesync.Status{}
	parseTimesyncStatus(`       Server: 10.0.10.1 (_gateway)
Poll interval: 34min 8s (min: 32s; max 34min 8s)
         Leap: normal
      Version: 4
      Stratum: 2
    Reference: C0248F8A
    Precision: 1us (-24)
Root distance: 26.413ms (max: 5s)
       Offset: -1.035ms
        Delay: 12.718ms
       Jitter: 3.013ms
 Packet count: 1053
    Frequency: +14.217ppm
`, st)
	// Stratum 2 is the server's, so the host is at 3; Offset is server
	// minus local, so -1.035ms means the local clock is 1.035ms ahead.
	if st.Reference != "_gateway (10.0.10.1)" || st.Stratum != 3 || st.Leap != "normal" || *st.OffsetMS != 1.035 || *st.FrequencyPPM != 14.217 {
		t.Errorf("got %+v", st)
	}
	if len(st.Sources) != 1 || !st.Sources[0].Reachable || st.Sources[0].State != timesync.StateSelected || st.Sources[0].Stratum != 2 || *st.Sources[0].OffsetMS != 1.035 {
		t.Errorf("sources %+v", st.Sources)
	}
}

func TestParseNtpq(t *testing.T) {
	st := &timesync.Status{}
	parseNtpqVars(`associd=0 status=0615 leap_none, sync_ntp, 1 event, clock_sync,
version="ntpd 4.2.8p15@1.3728-o Wed Sep 23 11:46:38 UTC 2020 (1)",
processor="x86_64", system="Linux/5.10.0-28-amd64", leap=00, stratum=3,
precision=-23, rootdelay=12.345, rootdisp=30.123, refid=192.0.2.1,
reftime=e9f1c3a2.12345678  Sat, Nov 28 2026 20:00:02.071, clock=e9f1c3b0.00000000
peer=12345, tc=10, mintc=3, offset=-0.234567, frequency=-12.345, sys_jitter=0.123456,
clk_jitter=0.045, clk_wander=0.002
`, st)
	// ntpq's offset is server minus local: -0.234567 means 0.234567ms ahead.
	if !*st.Synchronized || st.Stratum != 3 || st.Reference != "192.0.2.1" || *st.OffsetMS != 0.234567 || *st.FrequencyPPM != -12.345 {
		t.Errorf("rv: %+v", st)
	}
	st = &timesync.Status{}
	parseNtpqVars("associd=0 status=c016 leap_alarm, sync_unspec, 1 event, restart,\nleap=11, stratum=16, refid=INIT, offset=0.000000\n", st)
	if *st.Synchronized || st.Leap != "unsynchronized" || st.OffsetMS != nil {
		t.Errorf("unsynced rv: %+v", st)
	}

	srcs := parseNtpqPeers(`     remote           refid      st t when poll reach   delay   offset  jitter
==============================================================================
 0.debian.pool.n .POOL.          16 p    -   64    0    0.000   +0.000   0.000
*192.0.2.1       .GPS.            1 u   35   64  377    0.512   -0.123   0.045
+192.0.2.2       192.0.2.1        2 u   40   64  377    0.611    0.201   0.050
 192.0.2.3       .INIT.          16 u    -   64    0    0.000   +0.000   0.000
x192.0.2.4       192.0.2.1        2 u   12   64  377    1.000  250.000   0.100
`)
	if len(srcs) != 4 {
		t.Fatalf("peers: %+v", srcs)
	}
	if s := srcs[0]; s.State != timesync.StateSelected || !s.Reachable || s.Stratum != 1 || *s.OffsetMS != 0.123 {
		t.Errorf("sys peer %+v", s)
	}
	if s := srcs[1]; *s.OffsetMS != -0.201 {
		t.Errorf("candidate offset %v", *s.OffsetMS)
	}
	if s := srcs[2]; s.State != timesync.StateUnreachable || s.Reachable {
		t.Errorf("unreachable %+v", s)
	}
	if srcs[3].State != timesync.StateFalseticker {
		t.Errorf("falseticker %+v", srcs[3])
	}

	// Remotes wider than the column wrap: the data is on the next line.
	wrapped := parseNtpqPeers(`     remote           refid      st t when poll reach   delay   offset  jitter
==============================================================================
*2001:db8:10::123
                 .GPS.            1 u   12   64  377    0.512   -0.104   0.020
+2001:db8:10::124
                 2001:db8:10::123 2 u   20   64  377    0.611    0.201   0.050
 192.0.2.3       .INIT.          16 u    -   64    0    0.000   +0.000   0.000
`)
	if len(wrapped) != 3 {
		t.Fatalf("wrapped peers: %+v", wrapped)
	}
	if s := wrapped[0]; s.Address != "2001:db8:10::123" || s.State != timesync.StateSelected || s.Stratum != 1 || *s.OffsetMS != 0.104 {
		t.Errorf("wrapped sys peer %+v", s)
	}
	if s := wrapped[1]; s.Address != "2001:db8:10::124" || s.State != timesync.StateCandidate || s.Stratum != 2 {
		t.Errorf("wrapped candidate %+v", s)
	}
	if wrapped[2].Address != "192.0.2.3" {
		t.Errorf("after wrapped %+v", wrapped[2])
	}
	if got := parseNTPConfLines("server 192.0.2.1 iburst\npool 0.debian.pool.ntp.org iburst\nserver 192.0.2.1\n"); len(got) != 2 || got[1] != "0.debian.pool.ntp.org" {
		t.Errorf("conf %v", got)
	}
}

func TestParseClock(t *testing.T) {
	tm, res, ok := parseClock("1795916152.171584149\n")
	if !ok || res != time.Microsecond || tm.UnixNano() != 1795916152171584149 {
		t.Errorf("got %v %v %v", tm, res, ok)
	}
	tm, res, ok = parseClock("1795916152.N\n") // busybox date
	if !ok || res != time.Second || tm.Unix() != 1795916152 {
		t.Errorf("busybox: %v %v %v", tm, res, ok)
	}
	if _, _, ok := parseClock("date: invalid option"); ok {
		t.Error("garbage parsed")
	}
}

// TestNTPRocky reads the navdev recording: chrony synced to the gateway,
// and the clock compared with a nav clock set to the recording time.
func TestNTPRocky(t *testing.T) {
	recorded := time.Unix(1795916537, 421234059)
	defer func(f func() time.Time) { navNow = f }(navNow)
	navNow = func() time.Time { return recorded.Add(-2 * time.Second) }
	env, _ := sshHost(t, "rocky10", nil)
	f, err := New().Collect(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	ntp, _ := f.Data["ntp"].(map[string]any)
	if ntp["daemon"] != "chrony" || ntp["reference"] != "10.0.10.1" || ntp["synchronized"] != true {
		t.Fatalf("ntp facts: %v", ntp)
	}
	if c, _ := ntp["configured"].([]any); len(c) != 1 || c[0] != "_gateway" {
		t.Errorf("configured: %v", ntp["configured"])
	}
	clock, _ := ntp["clock"].(map[string]any)
	if skew, _ := clock["skew_ms"].(float64); math.Abs(skew-2000) > 1 {
		t.Errorf("clock: %v", clock)
	}
}

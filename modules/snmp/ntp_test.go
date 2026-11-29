package snmp

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/timesync"
	snmpc "github.com/jeubanks/navigator/pkg/transport/snmp"
)

// TestNTPCRS328 reads switch1's recording: hrSystemDate is there (New
// York time, UTC-5), the NTPv4-MIB is not, so the NTP checks skip and the
// clock still counts.
func TestNTPCRS328(t *testing.T) {
	defer func(f func() time.Time) { navNow = f }(navNow)
	// 20:35:14 -05:00 is 01:35:14 UTC; nav reads it 0.5s later.
	navNow = func() time.Time { return time.Date(2026, 11, 29, 1, 35, 14, 500_000_000, time.UTC) }
	m, _ := fixtureModule(t, crs328)
	checks, err := m.Check(context.Background(), fixtureEnv(nil))
	if err != nil {
		t.Fatal(err)
	}
	var st *timesync.Status
	for _, c := range checks {
		switch c.ID {
		case "snmp.ntp":
			if c.Status != module.StatusSkip {
				t.Errorf("snmp.ntp = %s: %s", c.Status, c.Message)
			}
			st, _ = c.Details[timesync.DetailKey].(*timesync.Status)
		case "snmp.ntp-sources", "snmp.ntp-servers":
			if c.Status != module.StatusSkip {
				t.Errorf("%s = %s: %s", c.ID, c.Status, c.Message)
			}
		}
	}
	// Whole seconds: +0.5s, minus nav's 0.5s.
	if st == nil || st.Clock == nil || math.Abs(st.Clock.SkewMS) > 0.01 || st.Clock.UncertaintyMS != 500 {
		t.Fatalf("status %+v", st)
	}
}

func octets(oid string, b []byte) snmpc.PDU {
	return snmpc.PDU{OID: oid, Type: snmpc.OctetString, Bytes: b}
}

func integer(oid string, n int64) snmpc.PDU {
	return snmpc.PDU{OID: oid, Type: snmpc.Integer, Int: n}
}

func TestNTPv4MIB(t *testing.T) {
	s := &snapshot{scalars: map[string]snmpc.PDU{}}
	for _, p := range []snmpc.PDU{
		integer(oNtpEntStatusCurrentMode, ntpSyncToRemote),
		{OID: oNtpEntStatusStratum, Type: snmpc.Gauge32, Uint: 3},
		octets(oNtpEntStatusActiveRefNm, []byte("ntp1.example.com")),
		octets(oNtpEntStatusActiveOffset, []byte("0.532 ms")),
	} {
		s.scalars[p.OID] = p
	}
	st := parseNTP(s)
	if !*st.Synchronized || st.Reference != "ntp1.example.com" || st.Stratum != 3 || *st.OffsetMS != 0.532 || st.Clock != nil {
		t.Fatalf("got %+v", st)
	}
	s.scalars[oNtpEntStatusCurrentMode] = integer(oNtpEntStatusCurrentMode, ntpNotRunning)
	if st := parseNTP(s); st.Enabled == nil || *st.Enabled {
		t.Errorf("not running: %+v", st)
	}
}

func TestDateAndTime(t *testing.T) {
	got, ok := dateAndTime([]byte{0x07, 0xEA, 11, 28, 20, 35, 14, 3, '-', 5, 0})
	if want := time.Date(2026, 11, 29, 1, 35, 14, 300_000_000, time.UTC); !ok || !got.Equal(want) {
		t.Errorf("got %v %v", got, ok)
	}
	got, ok = dateAndTime([]byte{0x07, 0xEA, 11, 28, 20, 35, 14, 0, '+', 5, 30})
	if want := time.Date(2026, 11, 28, 15, 5, 14, 0, time.UTC); !ok || !got.Equal(want) {
		t.Errorf("+05:30: got %v %v", got, ok)
	}
	// No UTC offset: cannot be compared.
	if _, ok := dateAndTime([]byte{0x07, 0xEA, 11, 28, 20, 35, 14, 0}); ok {
		t.Error("8-byte DateAndTime accepted")
	}
}

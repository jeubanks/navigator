package snmp

import (
	"encoding/binary"
	"time"

	"github.com/jeubanks/navigator/pkg/timesync"
)

// ntpEntStatusCurrentMode values (NTPv4-MIB).
const (
	ntpNotRunning      = 1
	ntpNotSynchronized = 2
	ntpNoneConfigured  = 3
	ntpSyncToLocal     = 4
	ntpSyncToRefclock  = 5
	ntpSyncToRemote    = 6
)

// parseNTP reads the NTPv4-MIB status scalars and hrSystemDate. Most
// switches implement neither standard NTP MIB; then the NTP checks skip,
// and the clock reading alone still feeds the skew check across targets.
func parseNTP(s *snapshot) *timesync.Status {
	st := &timesync.Status{}
	st.Clock = parseSystemDate(s)
	mode, ok := s.scalar(oNtpEntStatusCurrentMode)
	if !ok {
		st.Unavailable = map[string]string{"daemon": "the agent does not report NTP state (no NTPv4-MIB, RFC 5907)"}
		return st
	}
	st.Daemon, st.Running = timesync.DaemonSNMP, []string{timesync.DaemonSNMP}
	st.Stratum = int(s.num(oNtpEntStatusStratum))
	ref := s.str(oNtpEntStatusActiveRefNm)
	if ref == "" {
		ref = s.str(oNtpEntStatusActiveRefID)
	}
	switch mode.Number() {
	case ntpNotRunning:
		st.Enabled = timesync.Bool(false)
		return st
	case ntpSyncToRefclock, ntpSyncToRemote:
		st.Synchronized = timesync.Bool(true)
		st.Reference = ref
		if off, ok := timesync.ParseDurationMS(s.str(oNtpEntStatusActiveOffset), "ms"); ok {
			st.OffsetMS = timesync.Float(off)
		}
	case ntpSyncToLocal:
		st.Synchronized = timesync.Bool(false)
		st.Reference = "local clock"
	case ntpNoneConfigured:
		st.Synchronized = timesync.Bool(false)
		st.Unavailable = map[string]string{"servers": "the agent reports no NTP servers configured"}
	case ntpNotSynchronized:
		st.Synchronized = timesync.Bool(false)
	}
	if ref != "" && st.Synchronized != nil && *st.Synchronized {
		st.Sources = []timesync.Source{{Address: ref, State: timesync.StateSelected, Reachable: true, OffsetMS: st.OffsetMS}}
	}
	return st
}

// parseSystemDate reads hrSystemDate, a DateAndTime (RFC 2579): year (two
// bytes), month, day, hour, minutes, seconds, deci-seconds, then the
// direction ('+' or '-'), hours and minutes from UTC. A value without the
// UTC offset cannot be compared and is ignored.
func parseSystemDate(s *snapshot) *timesync.Clock {
	p, ok := s.scalar(oHrSystemDate)
	if !ok || s.clockBefore.IsZero() {
		return nil
	}
	t, ok := dateAndTime(p.Bytes)
	if !ok {
		return nil
	}
	// Agents fill deci-seconds unevenly (RouterOS always sends 0), so
	// count the reading as whole seconds.
	return timesync.Measure(s.clockBefore, s.clockAfter, t.Truncate(time.Second), time.Second)
}

func dateAndTime(b []byte) (time.Time, bool) {
	if len(b) != 11 {
		return time.Time{}, false
	}
	year := int(binary.BigEndian.Uint16(b[0:2]))
	if year < 1970 || b[2] == 0 || b[3] == 0 {
		return time.Time{}, false
	}
	off := (int(b[9])*60 + int(b[10])) * 60
	switch b[8] {
	case '-':
		off = -off
	case '+':
	default:
		return time.Time{}, false
	}
	t := time.Date(year, time.Month(b[2]), int(b[3]), int(b[4]), int(b[5]), int(b[6]), int(b[7])*1e8, time.FixedZone("", off))
	return t.UTC(), true
}

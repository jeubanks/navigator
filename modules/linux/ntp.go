package linux

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jeubanks/navigator/pkg/timesync"
	"github.com/jeubanks/navigator/pkg/transport"
)

// Time synchronization commands. All are read-only and need no root:
// chronyc and ntpq ask the local daemon over its unprivileged query port.
const (
	// CmdTimeUnits lists the NTP daemons' states, one line per unit, in
	// timeUnits order. Debian names chrony "chrony" and ntpsec "ntpsec".
	CmdTimeUnits      = "systemctl is-active chronyd chrony systemd-timesyncd ntpd ntp ntpsec"
	CmdChronyTracking = "chronyc -c -n tracking"
	CmdChronySources  = "chronyc -c -n sources"
	// The configuration lists what the host is told to use; chronyc
	// shows what it resolved and polls. Missing files are fine.
	CmdChronyConf = "grep -hsE '^[[:space:]]*(server|pool|peer)[[:space:]]' /etc/chrony.conf /etc/chrony/chrony.conf /etc/chrony.d/*.conf /etc/chrony/conf.d/*.conf /etc/chrony/sources.d/*.sources"
	CmdTimesync   = "LC_ALL=C timedatectl timesync-status"
	CmdTimesyncCf = "timedatectl show-timesync"
	CmdNtpqPeers  = "ntpq -pn"
	CmdNtpqVars   = "ntpq -c rv"
	CmdNTPConf    = "grep -hsE '^[[:space:]]*(server|pool|peer)[[:space:]]' /etc/ntp.conf /etc/ntpsec/ntp.conf /etc/ntp/ntp.conf"
	// CmdClock reads the host's clock in Unix seconds, timed by nav to
	// compare clocks across targets. Without %N support (busybox) date
	// prints a literal N and the reading falls back to whole seconds.
	CmdClock = "date -u +%s.%N"
)

// timeUnits are the units CmdTimeUnits asks about, and their daemon.
var timeUnits = []struct{ unit, daemon string }{
	{"chronyd", timesync.DaemonChrony},
	{"chrony", timesync.DaemonChrony},
	{"systemd-timesyncd", timesync.DaemonTimesyncd},
	{"ntpd", timesync.DaemonNTPd},
	{"ntp", timesync.DaemonNTPd},
	{"ntpsec", timesync.DaemonNTPd},
}

// navNow is nav's clock; tests replace it.
var navNow = time.Now

// readClock runs CmdClock on its own, between two readings of nav's clock,
// so nothing else queues in the round trip.
func readClock(ctx context.Context, tr transport.Transport) (*timesync.Clock, error) {
	before := navNow()
	res, err := tr.Run(ctx, CmdClock)
	after := navNow()
	if err != nil {
		return nil, err
	}
	o := output{stdout: res.Stdout, stderr: res.Stderr, code: res.ExitCode}
	if err := o.failure(CmdClock); err != nil {
		return nil, err
	}
	t, res2, ok := parseClock(res.Stdout)
	if !ok {
		return nil, fmt.Errorf("date printed %q", firstLine(res.Stdout))
	}
	return timesync.Measure(before, after, t, res2), nil
}

// parseClock reads "1795916152.171584149" (or "1795916152.N").
func parseClock(s string) (time.Time, time.Duration, bool) {
	s = firstLine(s)
	secs, frac, _ := strings.Cut(s, ".")
	n, err := strconv.ParseInt(secs, 10, 64)
	if err != nil {
		return time.Time{}, 0, false
	}
	if frac == "" || strings.Trim(frac, "0123456789") != "" {
		return time.Unix(n, 0), time.Second, true
	}
	for len(frac) < 9 {
		frac += "0"
	}
	ns, _ := strconv.ParseInt(frac[:9], 10, 64)
	return time.Unix(n, ns), time.Microsecond, true
}

// timeDaemons parses CmdTimeUnits into the active daemons, in order and
// without repeats. ok is false when systemctl did not answer.
func timeDaemons(o output) ([]string, bool) {
	ls := lines(o.stdout)
	if o.err != nil || len(ls) != len(timeUnits) {
		return nil, false
	}
	var out []string
	for i, u := range timeUnits {
		if strings.TrimSpace(ls[i]) == "active" && !slices.Contains(out, u.daemon) {
			out = append(out, u.daemon)
		}
	}
	return out, true
}

// ntpCommands are the commands gatherNTP reads for the active daemons.
func ntpCommands(daemons []string, systemd bool) []string {
	if !systemd {
		// No systemd: ask whichever daemon answers.
		return []string{CmdChronyTracking, CmdChronySources, CmdChronyConf, CmdNtpqVars, CmdNtpqPeers, CmdNTPConf}
	}
	var cmds []string
	for _, d := range daemons {
		switch d {
		case timesync.DaemonChrony:
			cmds = append(cmds, CmdChronyTracking, CmdChronySources, CmdChronyConf)
		case timesync.DaemonTimesyncd:
			cmds = append(cmds, CmdTimesync, CmdTimesyncCf)
		case timesync.DaemonNTPd:
			cmds = append(cmds, CmdNtpqVars, CmdNtpqPeers, CmdNTPConf)
		}
	}
	return cmds
}

// gatherNTP reads the time synchronization state. clock is nav's reading
// of the host clock, or nil.
func gatherNTP(r *runner, clock *timesync.Clock, clockErr error) *timesync.Status {
	st := &timesync.Status{Clock: clock, Unavailable: map[string]string{}}
	if clockErr != nil {
		st.Unavailable["clock"] = clockErr.Error()
	}
	td := parseKeyValues(r.get(CmdTime).stdout)
	st.Timezone = td["Timezone"]

	daemons, systemd := timeDaemons(r.get(CmdTimeUnits))
	r.prefetch(ntpCommands(daemons, systemd)...)
	if !systemd {
		// Probe: a daemon that answers its query tool is running.
		if r.get(CmdChronyTracking).code == 0 && r.get(CmdChronyTracking).err == nil {
			daemons = append(daemons, timesync.DaemonChrony)
		}
		if o := r.get(CmdNtpqVars); o.err == nil && o.code == 0 && strings.Contains(o.stdout, "stratum=") {
			daemons = append(daemons, timesync.DaemonNTPd)
		}
		if len(daemons) == 0 {
			st.Unavailable["daemon"] = "systemctl did not answer, and neither chronyc nor ntpq reached a daemon"
		}
	}
	st.Running = daemons
	if len(daemons) == 0 {
		if len(st.Unavailable) == 0 {
			st.Unavailable = nil
		}
		return st
	}
	// The daemon that disciplines the clock: chrony before ntpd before
	// timesyncd, which defers to the others when they are installed.
	for _, d := range []string{timesync.DaemonChrony, timesync.DaemonNTPd, timesync.DaemonTimesyncd} {
		if slices.Contains(daemons, d) {
			st.Daemon = d
			break
		}
	}
	switch st.Daemon {
	case timesync.DaemonChrony:
		readChrony(r, st)
	case timesync.DaemonNTPd:
		readNTPd(r, st)
	case timesync.DaemonTimesyncd:
		readTimesyncd(r, st)
	}
	// The kernel's own flag, which timedatectl reports, when the daemon
	// did not say.
	if st.Synchronized == nil {
		if v, ok := td["NTPSynchronized"]; ok {
			st.Synchronized = timesync.Bool(v == "yes")
		}
	}
	if len(st.Unavailable) == 0 {
		st.Unavailable = nil
	}
	return st
}

func readChrony(r *runner, st *timesync.Status) {
	if out, err := r.ok(CmdChronyTracking); err != nil {
		st.Unavailable["tracking"] = err.Error()
	} else {
		parseChronyTracking(out, st)
	}
	if out, err := r.ok(CmdChronySources); err != nil {
		st.Unavailable["sources"] = err.Error()
	} else {
		st.Sources = parseChronySources(out)
	}
	st.Configured = parseNTPConfLines(r.get(CmdChronyConf).stdout)
}

// parseChronyTracking reads "chronyc -c tracking": reference ID, name,
// stratum, reference time, system time correction (positive = the clock
// is slow), last offset, RMS offset, frequency, residual frequency, skew,
// root delay, root dispersion, update interval, leap status.
func parseChronyTracking(out string, st *timesync.Status) {
	f := strings.Split(firstLine(out), ",")
	if len(f) < 14 {
		st.Unavailable["tracking"] = "unexpected chronyc output: " + firstLine(out)
		return
	}
	refid, name := strings.ToUpper(f[0]), f[1]
	st.Stratum, _ = strconv.Atoi(f[2])
	st.Leap = chronyLeap(f[13])
	if corr, err := strconv.ParseFloat(f[4], 64); err == nil {
		st.OffsetMS = timesync.Float(-corr * 1000)
	}
	if freq, err := strconv.ParseFloat(f[7], 64); err == nil {
		st.FrequencyPPM = timesync.Float(freq)
	}
	synced := st.Leap != "unsynchronized" && refid != "00000000" && st.Stratum > 0 && st.Stratum < 16
	switch {
	case refid == "7F7F0101":
		// "local" in chrony.conf: serving its own free-running clock.
		st.Reference = "local clock (chrony.conf local, no upstream)"
		synced = false
	case synced:
		st.Reference = name
	}
	st.Synchronized = timesync.Bool(synced)
	if !synced {
		st.OffsetMS = nil
	}
}

func chronyLeap(s string) string {
	switch strings.TrimSpace(s) {
	case "Normal":
		return "normal"
	case "Insert second":
		return "insert"
	case "Delete second":
		return "delete"
	case "Not synchronised":
		return "unsynchronized"
	}
	return strings.ToLower(strings.TrimSpace(s))
}

// parseChronySources reads "chronyc -c sources": mode (^ server, = peer,
// # reference clock), state, address, stratum, poll, reach (octal), last
// receive, adjusted offset, measured offset (seconds), error.
func parseChronySources(out string) []timesync.Source {
	var srcs []timesync.Source
	for _, l := range lines(out) {
		f := strings.Split(strings.TrimSpace(l), ",")
		if len(f) < 9 {
			continue
		}
		s := timesync.Source{Address: f[2], Reach: f[5], Mode: chronyMode(f[0])}
		s.Stratum, _ = strconv.Atoi(f[3])
		reach, _ := strconv.ParseInt(f[5], 8, 64)
		s.Reachable = reach != 0
		switch f[1] {
		case "*":
			s.State = timesync.StateSelected
		case "+":
			s.State = timesync.StateCandidate
		case "-", "~":
			s.State = timesync.StateOutlier
		case "x":
			s.State = timesync.StateFalseticker
		case "?":
			s.State = timesync.StateUnreachable
			if s.Reachable {
				s.State = timesync.StateOutlier // answers, but fails chrony's tests
			}
		default:
			s.State = timesync.StateUnknown
		}
		if off, err := strconv.ParseFloat(f[7], 64); err == nil && s.Reachable {
			s.OffsetMS = timesync.Float(off * 1000)
		}
		srcs = append(srcs, s)
	}
	return srcs
}

func chronyMode(m string) string {
	switch m {
	case "^":
		return "server"
	case "=":
		return "peer"
	case "#":
		return "refclock"
	}
	return ""
}

// parseNTPConfLines returns the names in server, pool and peer lines.
func parseNTPConfLines(out string) []string {
	var names []string
	for _, l := range lines(out) {
		f := strings.Fields(l)
		if len(f) >= 2 && !slices.Contains(names, f[1]) {
			names = append(names, f[1])
		}
	}
	return names
}

func readTimesyncd(r *runner, st *timesync.Status) {
	cfg := parseKeyValues(r.get(CmdTimesyncCf).stdout)
	for _, k := range []string{"LinkNTPServers", "SystemNTPServers"} {
		for _, s := range strings.Fields(cfg[k]) {
			if !slices.Contains(st.Configured, s) {
				st.Configured = append(st.Configured, s)
			}
		}
	}
	if len(st.Configured) == 0 {
		st.Configured = strings.Fields(cfg["FallbackNTPServers"])
	}
	out, err := r.ok(CmdTimesync)
	if err != nil {
		st.Unavailable["timesync-status"] = err.Error()
		return
	}
	parseTimesyncStatus(out, st)
}

// parseTimesyncStatus reads "timedatectl timesync-status":
//
//	Server: 10.0.10.1 (_gateway)
//	Stratum: 2
//	Offset: -1.035ms
//	Packet count: 1053
func parseTimesyncStatus(out string, st *timesync.Status) {
	kv := map[string]string{}
	for _, l := range lines(out) {
		if k, v, ok := strings.Cut(l, ":"); ok {
			kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	server := kv["Server"]
	addr, name, _ := strings.Cut(server, " ")
	name = strings.Trim(name, "()")
	if addr == "" || addr == "n/a" || addr == "null" {
		return
	}
	// Stratum is the server's; the host is one below it, as chrony, ntpq
	// rv and RouterOS report.
	srvStratum, _ := strconv.Atoi(kv["Stratum"])
	if srvStratum > 0 {
		st.Stratum = min(srvStratum+1, 16) // 16: unsynchronized
	}
	switch strings.ToLower(kv["Leap"]) {
	case "normal":
		st.Leap = "normal"
	case "not-synchronized", "not synchronized", "unsynchronized":
		st.Leap = "unsynchronized"
	case "insert-second", "insert second":
		st.Leap = "insert"
	case "delete-second", "delete second":
		st.Leap = "delete"
	}
	src := timesync.Source{Address: addr, Name: name, Stratum: srvStratum, Mode: "server"}
	packets, _ := strconv.Atoi(kv["Packet count"])
	// Offset is RFC 5905 theta, the server minus the local clock: negate
	// it so positive means the local clock is ahead.
	if off, ok := timesync.ParseDurationMS(kv["Offset"], "ms"); ok {
		st.OffsetMS = timesync.Float(-off)
		src.OffsetMS = timesync.Float(-off)
	}
	src.Reachable = packets > 0 && src.OffsetMS != nil
	src.State = timesync.StateUnreachable
	if src.Reachable {
		src.State = timesync.StateSelected
	}
	if f, ok := strings.CutSuffix(kv["Frequency"], "ppm"); ok {
		if v, err := strconv.ParseFloat(f, 64); err == nil {
			st.FrequencyPPM = timesync.Float(v)
		}
	}
	st.Reference = src.Address
	if name != "" && name != addr {
		st.Reference = name + " (" + addr + ")"
	}
	st.Sources = []timesync.Source{src}
}

func readNTPd(r *runner, st *timesync.Status) {
	if out, err := r.ok(CmdNtpqVars); err != nil {
		st.Unavailable["ntpq rv"] = err.Error()
	} else {
		parseNtpqVars(out, st)
	}
	if out, err := r.ok(CmdNtpqPeers); err != nil {
		st.Unavailable["ntpq peers"] = err.Error()
	} else {
		st.Sources = parseNtpqPeers(out)
	}
	st.Configured = parseNTPConfLines(r.get(CmdNTPConf).stdout)
}

// parseNtpqVars reads "ntpq -c rv": comma-separated name=value pairs over
// several lines, values possibly quoted. leap 11 or stratum 16 means
// unsynchronized; offset is in milliseconds, server minus local (RFC 5905
// theta), so it is negated.
func parseNtpqVars(out string, st *timesync.Status) {
	kv := ntpqPairs(out)
	st.Stratum, _ = strconv.Atoi(kv["stratum"])
	switch kv["leap"] {
	case "00", "0":
		st.Leap = "normal"
	case "01", "1":
		st.Leap = "insert"
	case "10", "2":
		st.Leap = "delete"
	case "11", "3":
		st.Leap = "unsynchronized"
	}
	synced := st.Leap != "unsynchronized" && st.Stratum > 0 && st.Stratum < 16
	st.Synchronized = timesync.Bool(synced)
	if synced {
		st.Reference = kv["refid"]
		if off, err := strconv.ParseFloat(kv["offset"], 64); err == nil {
			st.OffsetMS = timesync.Float(-off)
		}
	}
	if f, err := strconv.ParseFloat(kv["frequency"], 64); err == nil {
		st.FrequencyPPM = timesync.Float(f)
	}
}

func ntpqPairs(out string) map[string]string {
	kv := map[string]string{}
	var b strings.Builder
	inQ := false
	flush := func() {
		if k, v, ok := strings.Cut(strings.TrimSpace(b.String()), "="); ok {
			kv[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
		}
		b.Reset()
	}
	for _, c := range out {
		switch {
		case c == '"':
			inQ = !inQ
			b.WriteRune(c)
		case (c == ',' || c == '\n') && !inQ:
			flush()
		default:
			b.WriteRune(c)
		}
	}
	flush()
	return kv
}

// parseNtpqPeers reads "ntpq -pn": a tally code, then remote, refid, st,
// t, when, poll, reach (octal), delay, offset and jitter in milliseconds.
// The offset is server minus local (RFC 5905 theta), so it is negated.
// A remote longer than its column (an IPv6 address) is printed alone and
// its data on the next line. Pool placeholders (type p, refid .POOL.) are
// not sources.
func parseNtpqPeers(out string) []timesync.Source {
	var srcs []timesync.Source
	ls := lines(out)
	for i := 0; i < len(ls); i++ {
		l := ls[i]
		if strings.HasPrefix(strings.TrimSpace(l), "remote") || strings.HasPrefix(l, "===") {
			continue
		}
		tally := l[0]
		f := strings.Fields(l[1:])
		if len(f) == 1 && i+1 < len(ls) {
			i++
			f = append(f, strings.Fields(ls[i])...)
		}
		if len(f) < 10 {
			continue
		}
		if f[3] == "p" || f[1] == ".POOL." {
			continue
		}
		s := timesync.Source{Address: f[0], Reach: f[6], Mode: ntpqMode(f[3])}
		s.Stratum, _ = strconv.Atoi(f[2])
		reach, _ := strconv.ParseInt(f[6], 8, 64)
		s.Reachable = reach != 0
		switch tally {
		case '*', 'o':
			s.State = timesync.StateSelected
		case '+', '#':
			s.State = timesync.StateCandidate
		case '-', '.':
			s.State = timesync.StateOutlier
		case 'x':
			s.State = timesync.StateFalseticker
		default:
			s.State = timesync.StateOutlier
			if !s.Reachable {
				s.State = timesync.StateUnreachable
			}
		}
		if off, err := strconv.ParseFloat(f[8], 64); err == nil && s.Reachable {
			s.OffsetMS = timesync.Float(-off)
		}
		srcs = append(srcs, s)
	}
	return srcs
}

func ntpqMode(t string) string {
	switch t {
	case "u":
		return "server"
	case "s":
		return "peer"
	case "l":
		return "refclock"
	case "b", "m", "B", "M":
		return "broadcast"
	}
	return ""
}

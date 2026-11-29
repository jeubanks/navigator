package netfs

import (
	"strconv"
	"strings"
)

// MountStats are an NFS mount's counters from /proc/self/mountstats. All
// are cumulative since the mount; Sub gives the change between readings.
type MountStats struct {
	AgeSeconds int64             `json:"age_s"`
	Xprt       Xprt              `json:"xprt"`
	Ops        map[string]OpStat `json:"ops,omitempty"` // operations with any calls
	// Sampled is set on a difference: the seconds between the readings.
	Sampled float64 `json:"sampled_s,omitempty"`
}

// Xprt is the RPC transport line (tcp or rdma).
type Xprt struct {
	Proto    string `json:"proto"`
	Connects int64  `json:"connects"`
	Sends    int64  `json:"sends"`
	Recvs    int64  `json:"recvs"`
	BadXIDs  int64  `json:"bad_xids"`
	// BacklogSum adds up the backlog queue length at each send, so
	// BacklogSum/Sends is the average backlog.
	BacklogSum int64 `json:"backlog_sum"`
}

// OpStat is one operation's counters.
type OpStat struct {
	Ops           int64 `json:"ops"`
	Transmissions int64 `json:"transmissions"`
	MajorTimeouts int64 `json:"major_timeouts"`
	BytesSent     int64 `json:"bytes_sent"`
	BytesRecv     int64 `json:"bytes_recv"`
	QueueMS       int64 `json:"queue_ms"`   // total
	RTTMS         int64 `json:"rtt_ms"`     // total
	ExecuteMS     int64 `json:"execute_ms"` // total
	Errors        int64 `json:"errors,omitempty"`
}

// Retrans is transmissions beyond the first.
func (o OpStat) Retrans() int64 { return max(0, o.Transmissions-o.Ops) }

// AvgRTT is the mean round trip in milliseconds.
func (o OpStat) AvgRTT() float64 { return avg(o.RTTMS, o.Ops) }

// AvgExecute is the mean time from queueing to reply, in milliseconds.
func (o OpStat) AvgExecute() float64 { return avg(o.ExecuteMS, o.Ops) }

func avg(total, n int64) float64 {
	if n == 0 {
		return 0
	}
	return float64(total) / float64(n)
}

// Totals adds up every operation.
func (s *MountStats) Totals() OpStat {
	var t OpStat
	for _, o := range s.Ops {
		t.Ops += o.Ops
		t.Transmissions += o.Transmissions
		t.MajorTimeouts += o.MajorTimeouts
		t.RTTMS += o.RTTMS
		t.ExecuteMS += o.ExecuteMS
		t.Errors += o.Errors
	}
	return t
}

// Sub returns s minus earlier, over secs seconds.
func (s *MountStats) Sub(earlier *MountStats, secs float64) *MountStats {
	d := &MountStats{AgeSeconds: s.AgeSeconds, Sampled: secs, Ops: map[string]OpStat{}}
	d.Xprt = Xprt{
		Proto:      s.Xprt.Proto,
		Connects:   s.Xprt.Connects - earlier.Xprt.Connects,
		Sends:      s.Xprt.Sends - earlier.Xprt.Sends,
		Recvs:      s.Xprt.Recvs - earlier.Xprt.Recvs,
		BadXIDs:    s.Xprt.BadXIDs - earlier.Xprt.BadXIDs,
		BacklogSum: s.Xprt.BacklogSum - earlier.Xprt.BacklogSum,
	}
	for name, o := range s.Ops {
		e := earlier.Ops[name]
		diff := OpStat{
			Ops: o.Ops - e.Ops, Transmissions: o.Transmissions - e.Transmissions, MajorTimeouts: o.MajorTimeouts - e.MajorTimeouts,
			BytesSent: o.BytesSent - e.BytesSent, BytesRecv: o.BytesRecv - e.BytesRecv,
			QueueMS: o.QueueMS - e.QueueMS, RTTMS: o.RTTMS - e.RTTMS, ExecuteMS: o.ExecuteMS - e.ExecuteMS, Errors: o.Errors - e.Errors,
		}
		if diff != (OpStat{}) {
			d.Ops[name] = diff
		}
	}
	return d
}

// ParseMountstats returns NFS mounts' counters by mount point.
func ParseMountstats(s string) map[string]*MountStats {
	out := map[string]*MountStats{}
	var cur *MountStats
	inOps := false
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(line, "device ") {
			cur, inOps = nil, false
			// device SRC mounted on MNT with fstype TYPE ...
			f := strings.Fields(line)
			if len(f) >= 5 && f[2] == "mounted" && f[3] == "on" && IsNFS(fstypeOf(f)) {
				cur = &MountStats{Ops: map[string]OpStat{}}
				out[unescape(f[4])] = cur
			}
			continue
		}
		if cur == nil {
			continue
		}
		t := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(t, "age:"):
			cur.AgeSeconds = atoi(strings.TrimSpace(strings.TrimPrefix(t, "age:")))
		case strings.HasPrefix(t, "xprt:"):
			cur.Xprt = parseXprt(strings.Fields(strings.TrimPrefix(t, "xprt:")))
		case t == "per-op statistics":
			inOps = true
		case inOps:
			name, rest, ok := strings.Cut(t, ":")
			if !ok {
				continue
			}
			n := fieldsInt(rest)
			if len(n) < 8 || n[0] == 0 && n[1] == 0 {
				continue
			}
			o := OpStat{Ops: n[0], Transmissions: n[1], MajorTimeouts: n[2], BytesSent: n[3], BytesRecv: n[4], QueueMS: n[5], RTTMS: n[6], ExecuteMS: n[7]}
			if len(n) > 8 {
				o.Errors = n[8]
			}
			cur.Ops[strings.TrimSpace(name)] = o
		}
	}
	return out
}

// fstypeOf finds the word after "fstype".
func fstypeOf(f []string) string {
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "fstype" {
			return f[i+1]
		}
	}
	return ""
}

// parseXprt reads the transport counters. Field layouts:
//
//	tcp:  port bind connects connect_time idle_time sends recvs bad_xids req_u bklog_u ...
//	udp:  port bind sends recvs bad_xids req_u bklog_u ...
//	rdma: port bind connects connect_time idle_time sends recvs bad_xids ...
func parseXprt(f []string) Xprt {
	if len(f) == 0 {
		return Xprt{}
	}
	x := Xprt{Proto: f[0]}
	n := fieldsInt(strings.Join(f[1:], " "))
	get := func(i int) int64 {
		if i < len(n) {
			return n[i]
		}
		return 0
	}
	switch x.Proto {
	case "udp":
		x.Sends, x.Recvs, x.BadXIDs, x.BacklogSum = get(2), get(3), get(4), get(6)
	default:
		x.Connects, x.Sends, x.Recvs, x.BadXIDs, x.BacklogSum = get(2), get(5), get(6), get(7), get(9)
	}
	return x
}

func fieldsInt(s string) []int64 {
	var out []int64
	for _, w := range strings.Fields(s) {
		out = append(out, atoi(w))
	}
	return out
}

func atoi(s string) int64 {
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

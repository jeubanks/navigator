package netfs

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Event is a kernel log message about a network file system.
type Event struct {
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"` // not-responding, ok, stale, smb-not-responding, other
	Server string    `json:"server,omitempty"`
	Text   string    `json:"text"`
}

// KlogPattern selects the kernel messages ParseKlog understands, for
// journalctl -g (PCRE, case-sensitive because it has capitals).
const KlogPattern = `^(nfs|nfs4|NFS|NFSD|nfsd|lockd|RPC|CIFS|cifs)[: ]`

var (
	reNotResponding = regexp.MustCompile(`^(?:nfs|lockd): server (\S+) not responding`)
	reOK            = regexp.MustCompile(`^(?:nfs|lockd): server (\S+) OK`)
	reSMBNoResponse = regexp.MustCompile(`^CIFS: VFS: \\\\(\S+?) has not responded`)
	reStale         = regexp.MustCompile(`(?i)stale (?:nfs )?file handle`)
)

// ParseKlog reads journalctl -o short-unix lines ("<unix-seconds> host
// kernel: message"), oldest first.
func ParseKlog(s string) []Event {
	var out []Event
	for _, line := range strings.Split(s, "\n") {
		ts, rest, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		secs, err := strconv.ParseFloat(ts, 64)
		if err != nil {
			continue
		}
		_, msg, ok := strings.Cut(rest, "kernel: ")
		if !ok {
			continue
		}
		e := Event{Time: time.Unix(int64(secs), int64((secs-float64(int64(secs)))*1e9)).UTC(), Text: msg, Kind: "other"}
		switch {
		case reNotResponding.MatchString(msg):
			e.Kind, e.Server = "not-responding", reNotResponding.FindStringSubmatch(msg)[1]
		case reOK.MatchString(msg):
			e.Kind, e.Server = "ok", reOK.FindStringSubmatch(msg)[1]
		case reSMBNoResponse.MatchString(msg):
			e.Kind, e.Server = "smb-not-responding", reSMBNoResponse.FindStringSubmatch(msg)[1]
		case reStale.MatchString(msg):
			e.Kind = "stale"
		}
		out = append(out, e)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out
}

// Outages counts, per server, the times it stopped responding: a run of
// not-responding messages (the kernel repeats them) up to the next OK is one.
func Outages(events []Event) map[string]int {
	out := map[string]int{}
	down := map[string]bool{}
	for _, e := range events {
		switch e.Kind {
		case "not-responding":
			if !down[e.Server] {
				out[e.Server]++
				down[e.Server] = true
			}
		case "ok":
			down[e.Server] = false
		}
	}
	return out
}

// Unanswered returns servers whose latest not-responding message has no
// later OK, with the time it started.
func Unanswered(events []Event) map[string]time.Time {
	out := map[string]time.Time{}
	for _, e := range events {
		switch e.Kind {
		case "not-responding":
			if _, ok := out[e.Server]; !ok {
				out[e.Server] = e.Time
			}
		case "ok":
			delete(out, e.Server)
		}
	}
	return out
}

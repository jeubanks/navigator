package netfs

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// CIFSServer is one SMB server connection from /proc/fs/cifs/DebugData.
type CIFSServer struct {
	Host       string        `json:"host"`
	Dialect    string        `json:"dialect,omitempty"` // 3.1.1, 3.0.2, 2.1...
	TCPStatus  int           `json:"tcp_status"`        // 1 good, 3 needs reconnect
	Encryption string        `json:"encryption,omitempty"`
	Sessions   []CIFSSession `json:"sessions,omitempty"`
}

// CIFSSession is one authenticated session with its shares.
type CIFSSession struct {
	Status   int         `json:"status"` // 1 good, 3 needs reconnect
	Security string      `json:"security,omitempty"`
	Shares   []CIFSShare `json:"shares,omitempty"`
}

// CIFSShare is one tree connection.
type CIFSShare struct {
	Path   string `json:"path"`
	Status int    `json:"status"`
}

// Connection states shared by the kernel's server, session and tree
// status enums (CifsNew, CifsGood, CifsExiting, CifsNeedReconnect...).
const (
	CIFSGood          = 1
	CIFSNeedReconnect = 3
)

// CIFSStatusName names a status number.
func CIFSStatusName(n int) string {
	switch n {
	case 0:
		return "new"
	case 1:
		return "good"
	case 2:
		return "exiting"
	case 3:
		return "needs reconnect"
	case 4:
		return "negotiating"
	}
	return "state " + strconv.Itoa(n)
}

var (
	reCIFSHost    = regexp.MustCompile(`^\d+\) ConnectionId: \S+ Hostname: (\S+)`)
	reCIFSDialect = regexp.MustCompile(`Dialect 0x([0-9a-fA-F]+)`)
	reCIFSTCP     = regexp.MustCompile(`TCP status: (\d+)`)
	reCIFSEnc     = regexp.MustCompile(`^Encryption: (.+)$`)
	reCIFSSess    = regexp.MustCompile(`Session Status: (\d+)`)
	reCIFSSec     = regexp.MustCompile(`Security type: (\S+)`)
	reCIFSShare   = regexp.MustCompile(`^\d+\) (\\\\\S+) Mounts:`)
	reCIFSStatus  = regexp.MustCompile(`\bStatus: (\d+)`)
)

// dialectName turns 0x311 into 3.1.1.
func dialectName(hex string) string {
	switch strings.ToLower(hex) {
	case "311":
		return "3.1.1"
	case "302":
		return "3.0.2"
	case "300":
		return "3.0"
	case "210":
		return "2.1"
	case "202":
		return "2.0.2"
	case "0", "100":
		return "1.0"
	}
	return "0x" + hex
}

// ParseCIFSDebug reads /proc/fs/cifs/DebugData. Without root it shows only
// its header, and the result is empty.
func ParseCIFSDebug(s string) []CIFSServer {
	var out []CIFSServer
	var srv *CIFSServer
	var ses *CIFSSession
	inShares := false
	var share *CIFSShare
	for _, raw := range strings.Split(s, "\n") {
		line := strings.TrimSpace(raw)
		if m := reCIFSHost.FindStringSubmatch(line); m != nil && !strings.HasPrefix(raw, "\t") {
			out = append(out, CIFSServer{Host: m[1]})
			srv, ses, share, inShares = &out[len(out)-1], nil, nil, false
			continue
		}
		if srv == nil {
			continue
		}
		if m := reCIFSDialect.FindStringSubmatch(line); m != nil && ses == nil {
			srv.Dialect = dialectName(m[1])
		}
		if m := reCIFSTCP.FindStringSubmatch(line); m != nil {
			srv.TCPStatus, _ = strconv.Atoi(m[1])
		}
		if m := reCIFSEnc.FindStringSubmatch(line); m != nil && ses == nil {
			srv.Encryption = m[1]
		}
		switch {
		case line == "Shares:":
			inShares = true
			continue
		case line == "Sessions:":
			inShares = false
			continue
		case strings.HasPrefix(line, "Server interfaces:") || line == "MIDs:":
			inShares, share = false, nil
			continue
		}
		if m := reCIFSSess.FindStringSubmatch(line); m != nil && !inShares {
			srv.Sessions = append(srv.Sessions, CIFSSession{})
			ses = &srv.Sessions[len(srv.Sessions)-1]
			ses.Status, _ = strconv.Atoi(m[1])
			share = nil
			continue
		}
		if ses == nil {
			continue
		}
		if m := reCIFSSec.FindStringSubmatch(line); m != nil {
			ses.Security = m[1]
		}
		if inShares {
			if m := reCIFSShare.FindStringSubmatch(line); m != nil {
				ses.Shares = append(ses.Shares, CIFSShare{Path: m[1]})
				share = &ses.Shares[len(ses.Shares)-1]
				continue
			}
			if share != nil {
				if m := reCIFSStatus.FindStringSubmatch(line); m != nil {
					share.Status, _ = strconv.Atoi(m[1])
				}
			}
		}
	}
	return out
}

// CIFSStats is /proc/fs/cifs/Stats.
type CIFSStats struct {
	SessionReconnects int64            `json:"session_reconnects"`
	ShareReconnects   int64            `json:"share_reconnects"`
	FailedOps         map[string]int64 `json:"failed_ops,omitempty"` // by share
}

var (
	reReconnects = regexp.MustCompile(`^(\d+) session (\d+) share reconnects`)
	reStatShare  = regexp.MustCompile(`^\d+\) (\\\\\S+)`)
	reFailed     = regexp.MustCompile(`(\d+) failed`)
)

// ParseCIFSStats reads the reconnect counters and failed operations.
func ParseCIFSStats(s string) CIFSStats {
	st := CIFSStats{FailedOps: map[string]int64{}}
	share := ""
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if m := reReconnects.FindStringSubmatch(line); m != nil {
			st.SessionReconnects, _ = strconv.ParseInt(m[1], 10, 64)
			st.ShareReconnects, _ = strconv.ParseInt(m[2], 10, 64)
			continue
		}
		if m := reStatShare.FindStringSubmatch(line); m != nil {
			share = m[1]
			continue
		}
		if share == "" {
			continue
		}
		for _, m := range reFailed.FindAllStringSubmatch(line, -1) {
			n, _ := strconv.ParseInt(m[1], 10, 64)
			st.FailedOps[share] += n
		}
	}
	for k, v := range st.FailedOps {
		if v == 0 {
			delete(st.FailedOps, k)
		}
	}
	return st
}

// SmbConf is testparm -s output: sections (global, shares) of lowercased
// parameters. testparm prints only what differs from Samba's defaults.
type SmbConf map[string]map[string]string

// ParseTestparm reads testparm -s.
func ParseTestparm(s string) SmbConf {
	c := SmbConf{}
	var sec map[string]string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			name := strings.ToLower(line[1 : len(line)-1])
			sec = map[string]string{}
			c[name] = sec
			continue
		}
		if sec == nil || line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if ok {
			sec[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	return c
}

// Global returns a [global] parameter.
func (c SmbConf) Global(k string) string { return c["global"][k] }

// shareSynonyms are smb.conf parameters that set the same thing, so a
// share's value for one overrides [global]'s for any of them.
var shareSynonyms = [][]string{
	{"read only", "writable", "writeable", "write ok"},
	{"guest ok", "public"},
	{"path", "directory"},
	{"server smb encrypt", "smb encrypt"},
	{"guest only", "only guest"},
	{"create mask", "create mode"},
	{"directory mask", "directory mode"},
}

// Share returns a share's parameters with what [global] sets as their
// defaults: testparm -s prints a share parameter set in [global] only
// there, and every share inherits it unless it sets its own. Nil when
// there is no such section.
func (c SmbConf) Share(name string) map[string]string {
	own, ok := c[strings.ToLower(name)]
	if !ok {
		return nil
	}
	out := map[string]string{}
	for k, v := range c["global"] {
		out[k] = v
	}
	for k := range own {
		for _, group := range shareSynonyms {
			if slices.Contains(group, k) {
				for _, g := range group {
					delete(out, g)
				}
			}
		}
	}
	for k, v := range own {
		out[k] = v
	}
	return out
}

// Shares are the file shares: every section but global, printers, print$
// and printable ones.
func (c SmbConf) Shares() []string {
	var out []string
	for name, p := range c {
		if name == "global" || name == "printers" || name == "print$" || Yes(p["printable"]) {
			continue
		}
		out = append(out, name)
	}
	return out
}

// Yes reads a Samba boolean.
func Yes(v string) bool {
	switch strings.ToLower(v) {
	case "yes", "true", "1", "on":
		return true
	}
	return false
}

// SmbSession is one session from smbstatus -j.
type SmbSession struct {
	User       string `json:"username"`
	Machine    string `json:"remote_machine"`
	Dialect    string `json:"session_dialect"`
	Encryption struct {
		Degree string `json:"degree"`
	} `json:"encryption"`
	Signing struct {
		Degree string `json:"degree"`
	} `json:"signing"`
}

// ParseSmbstatus reads smbstatus -j sessions.
func ParseSmbstatus(s string) ([]SmbSession, error) {
	var v struct {
		Sessions map[string]SmbSession `json:"sessions"`
	}
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		return nil, err
	}
	out := make([]SmbSession, 0, len(v.Sessions))
	for _, ss := range v.Sessions {
		out = append(out, ss)
	}
	return out, nil
}

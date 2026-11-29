package netfs

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/netfs"
)

// CmdHostID gives what joins need to recognise this host from others:
// its addresses, names and clock.
const CmdHostID = `echo "addrs=$(hostname -I 2>/dev/null)"; echo "fqdn=$(hostname -f 2>/dev/null)"; echo "now=$(date +%s)"; echo "uid=$(id -u)"`

// joinKey is the Details key where a target's netfs results carry what the
// cross-target checks need.
const joinKey = "netfs"

// joinData is one host's side of the joins.
type joinData struct {
	Addresses []string             `json:"addresses,omitempty"`
	FQDN      string               `json:"fqdn,omitempty"`
	Clock     int64                `json:"clock,omitempty"`
	Mounts    []joinMount          `json:"mounts,omitempty"`
	Exports   []netfs.Export       `json:"exports,omitempty"`
	Versions  map[string]bool      `json:"nfs_versions,omitempty"`
	Shares    map[string]joinShare `json:"shares,omitempty"`
	SMBMin    string               `json:"smb_min_protocol,omitempty"`
	Domain    string               `json:"idmap_domain,omitempty"`
	Starved   bool                 `json:"threads_starved,omitempty"`
}

type joinMount struct {
	Type       string `json:"type"`
	Server     string `json:"server"`
	ServerAddr string `json:"server_addr,omitempty"`
	Remote     string `json:"remote"`
	MountPoint string `json:"mountpoint"`
	Version    string `json:"version,omitempty"`
	Sec        string `json:"sec,omitempty"`
	ReadOnly   bool   `json:"read_only,omitempty"`
	ClientAddr string `json:"client_addr,omitempty"`
	Slow       bool   `json:"slow,omitempty"`
}

type joinShare struct {
	Path     string `json:"path,omitempty"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

func (h *host) readHostID(ctx context.Context, x exec) {
	out, err := x.out(ctx, CmdHostID)
	if err != nil {
		return
	}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "addrs":
			h.hostAddrs = strings.Fields(v)
		case "fqdn":
			h.fqdn = v
		case "now":
			h.clock, _ = strconv.ParseInt(v, 10, 64)
		case "uid":
			if n, err := strconv.Atoi(v); err == nil {
				h.uid = n
			}
		}
	}
}

// attachJoin puts this host's join data on its first result.
func (h *host) attachJoin(out []module.CheckResult, latency module.CheckResult) {
	if len(out) == 0 {
		return
	}
	d := joinData{Addresses: h.hostAddrs, FQDN: h.fqdn, Clock: h.clock}
	for _, m := range append(append([]netfs.Mount{}, h.mounts...), h.smb.mounts...) {
		jm := joinMount{Type: m.Type, Server: m.Server, ServerAddr: m.ServerAddr, Remote: m.Remote, MountPoint: m.MountPoint,
			Version: m.Version, Sec: m.Sec, ReadOnly: m.ReadOnly, ClientAddr: m.Options["clientaddr"]}
		jm.Slow = latency.Status == module.StatusWarn && strings.Contains(latency.Message, m.MountPoint+" ")
		d.Mounts = append(d.Mounts, jm)
	}
	if s := h.server; s != nil {
		if s.present {
			d.Exports, d.Versions = s.served, s.versions
			if s.pool != nil && s.pool.Enqueued >= 100 && float64(s.pool.Waited()) > 0.1*float64(s.pool.Enqueued) {
				d.Starved = true
			}
		}
		d.Domain = firstNonEmpty(s.identity.idmapDomain, s.identity.dnsDomain)
		if sb := s.samba; sb != nil && sb.present && sb.conf != nil {
			d.Shares = map[string]joinShare{}
			for _, name := range sb.conf.Shares() {
				p := sb.conf[name]
				d.Shares[name] = joinShare{Path: p["path"], ReadOnly: !strings.EqualFold(p["read only"], "no") && !netfs.Yes(p["writable"]) && !netfs.Yes(p["writeable"])}
			}
			d.SMBMin = firstNonEmpty(sb.conf.Global("server min protocol"), sb.conf.Global("min protocol"))
		}
	}
	var m map[string]any
	if b, err := json.Marshal(d); err == nil && json.Unmarshal(b, &m) == nil {
		if out[0].Details == nil {
			out[0].Details = map[string]any{}
		}
		out[0].Details[joinKey] = m
	}
}

// joinOf reads a target's join data back from its results.
func joinOf(checks []module.CheckResult) (*joinData, bool) {
	for _, c := range checks {
		raw, ok := c.Details[joinKey]
		if !ok {
			continue
		}
		b, err := json.Marshal(raw)
		if err != nil {
			return nil, false
		}
		var d joinData
		if json.Unmarshal(b, &d) != nil {
			return nil, false
		}
		return &d, true
	}
	return nil, false
}

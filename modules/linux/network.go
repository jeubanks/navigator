package linux

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Network commands. All are read-only. The firewall commands and ss need
// root to see everything; with vars.sudo: true they run under "sudo -n".
const (
	CmdAddrs      = "ip -j -d -s addr show"
	CmdLinkSpeeds = "grep -sH . /sys/class/net/*/speed /sys/class/net/*/duplex; true"
	CmdRoutes4    = "ip -j -4 route show"
	CmdRoutes6    = "ip -j -6 route show"
	CmdResolvConf = "cat /etc/resolv.conf"
	CmdResolvectl = "resolvectl dns"
	CmdListening  = "ss -H -tulnp"
	CmdFirewalld  = "firewall-cmd --list-all"
	CmdUFW        = "ufw status verbose"
	CmdNft        = "nft -j list ruleset"

	// CmdUnits reports, one line each, whether the units in watchedUnits
	// are active. It exits non-zero when any is inactive.
	CmdUnits = "systemctl is-active NetworkManager systemd-networkd networking firewalld ufw nftables systemd-resolved frr bird"
)

var watchedUnits = []string{"NetworkManager", "systemd-networkd", "networking", "firewalld", "ufw", "nftables", "systemd-resolved", "frr", "bird"}

// parseUnits maps each watched unit to whether it is active. Without
// systemd every unit reads inactive.
func parseUnits(o output) map[string]bool {
	out := map[string]bool{}
	ls := lines(o.stdout)
	if o.err != nil || len(ls) != len(watchedUnits) {
		return out
	}
	for i, u := range watchedUnits {
		out[u] = strings.TrimSpace(ls[i]) == "active"
	}
	return out
}

func networkManager(units map[string]bool) string {
	for _, u := range []struct{ unit, name string }{
		{"NetworkManager", "NetworkManager"},
		{"systemd-networkd", "systemd-networkd"},
		{"networking", "ifupdown"},
	} {
		if units[u.unit] {
			return u.name
		}
	}
	return "unknown"
}

// --- Interfaces ---

type ipLink struct {
	Ifindex   int      `json:"ifindex"`
	Ifname    string   `json:"ifname"`
	Flags     []string `json:"flags"`
	MTU       int      `json:"mtu"`
	Operstate string   `json:"operstate"`
	LinkType  string   `json:"link_type"`
	Address   string   `json:"address"`
	Master    string   `json:"master"`
	Link      string   `json:"link"`
	Altnames  []string `json:"altnames"`
	Linkinfo  *struct {
		InfoKind      string         `json:"info_kind"`
		InfoData      map[string]any `json:"info_data"`
		InfoSlaveKind string         `json:"info_slave_kind"`
		InfoSlaveData map[string]any `json:"info_slave_data"`
	} `json:"linkinfo"`
	AddrInfo []struct {
		Family    string `json:"family"`
		Local     string `json:"local"`
		Prefixlen int    `json:"prefixlen"`
		Scope     string `json:"scope"`
		Dynamic   bool   `json:"dynamic"`
	} `json:"addr_info"`
	Stats64 *struct {
		Rx ifStats `json:"rx"`
		Tx ifStats `json:"tx"`
	} `json:"stats64"`
}

type ifStats struct {
	Bytes   uint64 `json:"bytes"`
	Packets uint64 `json:"packets"`
	Errors  uint64 `json:"errors"`
	Dropped uint64 `json:"dropped"`
}

func (l ipLink) kind() string {
	if l.Linkinfo != nil && l.Linkinfo.InfoKind != "" {
		return l.Linkinfo.InfoKind
	}
	switch l.LinkType {
	case "loopback":
		return "loopback"
	case "ether":
		return "ethernet"
	}
	return l.LinkType
}

// parseSpeeds reads "grep -H" output of /sys/class/net/<if>/{speed,duplex}.
func parseSpeeds(s string) map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, l := range lines(s) {
		path, val, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		parts := strings.Split(path, "/")
		if len(parts) < 2 {
			continue
		}
		ifn, attr := parts[len(parts)-2], parts[len(parts)-1]
		if out[ifn] == nil {
			out[ifn] = map[string]string{}
		}
		out[ifn][attr] = strings.TrimSpace(val)
	}
	return out
}

// networkLinks parses ip -j -d -s addr show into interfaces plus the bonds,
// VLANs and bridges among them.
func networkLinks(addrJSON, speeds string) (ifaces, bonds, vlans, bridges []map[string]any, err error) {
	var links []ipLink
	if err := json.Unmarshal([]byte(addrJSON), &links); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("parse ip addr: %w", err)
	}
	sp := parseSpeeds(speeds)
	ifaces, bonds, vlans, bridges = []map[string]any{}, []map[string]any{}, []map[string]any{}, []map[string]any{}
	for _, l := range links {
		addrs := []string{}
		for _, a := range l.AddrInfo {
			if a.Local != "" {
				addrs = append(addrs, a.Local+"/"+strconv.Itoa(a.Prefixlen))
			}
		}
		m := map[string]any{
			"name":      l.Ifname,
			"index":     l.Ifindex,
			"kind":      l.kind(),
			"state":     strings.ToLower(l.Operstate),
			"admin_up":  slices.Contains(l.Flags, "UP"),
			"carrier":   slices.Contains(l.Flags, "LOWER_UP"),
			"mtu":       l.MTU,
			"addresses": addrs,
		}
		if l.Address != "" && l.LinkType != "loopback" {
			m["mac"] = l.Address
		}
		if l.Master != "" {
			m["master"] = l.Master
		}
		if l.Link != "" {
			m["parent"] = l.Link
		}
		if len(l.Altnames) > 0 {
			m["altnames"] = l.Altnames
		}
		if s, err := strconv.Atoi(sp[l.Ifname]["speed"]); err == nil && s > 0 {
			m["speed_mbps"] = s
		}
		if d := sp[l.Ifname]["duplex"]; d != "" && d != "unknown" {
			m["duplex"] = d
		}
		if st := l.Stats64; st != nil {
			m["rx_bytes"], m["tx_bytes"] = st.Rx.Bytes, st.Tx.Bytes
			m["rx_errors"], m["tx_errors"] = st.Rx.Errors, st.Tx.Errors
			m["rx_dropped"], m["tx_dropped"] = st.Rx.Dropped, st.Tx.Dropped
		}
		ifaces = append(ifaces, m)

		if l.Linkinfo == nil {
			continue
		}
		data := l.Linkinfo.InfoData
		switch l.Linkinfo.InfoKind {
		case "bond":
			b := map[string]any{"name": l.Ifname, "members": bondMembers(links, l.Ifname)}
			if v := str(data["mode"]); v != "" {
				b["mode"] = v
			}
			if v, ok := data["miimon"].(float64); ok {
				b["miimon_ms"] = int(v)
			}
			if v := str(data["xmit_hash_policy"]); v != "" {
				b["xmit_hash_policy"] = v
			}
			if v := str(data["ad_lacp_rate"]); v != "" {
				b["lacp_rate"] = v
			}
			bonds = append(bonds, b)
		case "vlan":
			v := map[string]any{"name": l.Ifname, "parent": l.Link}
			if id, ok := data["id"].(float64); ok {
				v["id"] = int(id)
			}
			if p := str(data["protocol"]); p != "" {
				v["protocol"] = p
			}
			vlans = append(vlans, v)
		case "bridge":
			br := map[string]any{"name": l.Ifname, "members": membersOf(links, l.Ifname)}
			if v, ok := data["stp_state"].(float64); ok {
				br["stp"] = v != 0
			}
			if v, ok := data["vlan_filtering"].(float64); ok {
				br["vlan_filtering"] = v != 0
			}
			bridges = append(bridges, br)
		}
	}
	return ifaces, bonds, vlans, bridges, nil
}

func membersOf(links []ipLink, master string) []string {
	out := []string{}
	for _, l := range links {
		if l.Master == master {
			out = append(out, l.Ifname)
		}
	}
	return out
}

func bondMembers(links []ipLink, bond string) []map[string]any {
	out := []map[string]any{}
	for _, l := range links {
		if l.Master != bond {
			continue
		}
		m := map[string]any{"name": l.Ifname, "carrier": slices.Contains(l.Flags, "LOWER_UP")}
		if l.Linkinfo != nil && l.Linkinfo.InfoSlaveKind == "bond" {
			d := l.Linkinfo.InfoSlaveData
			if v := str(d["state"]); v != "" {
				m["state"] = strings.ToLower(v)
			}
			if v := str(d["mii_status"]); v != "" {
				m["mii_status"] = strings.ToLower(v)
			}
			if v, ok := d["link_failure_count"].(float64); ok {
				m["link_failures"] = int(v)
			}
		}
		out = append(out, m)
	}
	return out
}

// --- Routes ---

type ipRoute struct {
	Dst      string   `json:"dst"`
	Gateway  string   `json:"gateway"`
	Dev      string   `json:"dev"`
	Protocol string   `json:"protocol"`
	Scope    string   `json:"scope"`
	Prefsrc  string   `json:"prefsrc"`
	Metric   *int     `json:"metric"`
	Type     string   `json:"type"`
	Flags    []string `json:"flags"`
	Nexthops []struct {
		Gateway string   `json:"gateway"`
		Dev     string   `json:"dev"`
		Flags   []string `json:"flags"`
	} `json:"nexthops"`
}

func parseRoutes(family, s string) ([]map[string]any, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var rs []ipRoute
	if err := json.Unmarshal([]byte(s), &rs); err != nil {
		return nil, fmt.Errorf("parse ip %s route: %w", family, err)
	}
	out := make([]map[string]any, 0, len(rs))
	for _, r := range rs {
		m := map[string]any{"family": family, "dst": r.Dst}
		if r.Type != "" && r.Type != "unicast" {
			m["type"] = r.Type
		}
		if r.Gateway != "" {
			m["gateway"] = r.Gateway
		}
		if r.Dev != "" {
			m["dev"] = r.Dev
		}
		if len(r.Nexthops) > 0 {
			hops := make([]string, 0, len(r.Nexthops))
			for _, h := range r.Nexthops {
				hops = append(hops, h.Gateway+" dev "+h.Dev)
			}
			m["nexthops"] = hops
		}
		if r.Protocol != "" {
			m["protocol"] = r.Protocol
		}
		if r.Prefsrc != "" {
			m["src"] = r.Prefsrc
		}
		if r.Metric != nil {
			m["metric"] = *r.Metric
		}
		out = append(out, m)
	}
	return out, nil
}

func defaultGateways(routes []map[string]any) []string {
	out := []string{}
	for _, r := range routes {
		if r["dst"] != "default" {
			continue
		}
		if gw, ok := r["gateway"].(string); ok {
			out = append(out, fmt.Sprintf("%s dev %v", gw, r["dev"]))
		}
		if hops, ok := r["nexthops"].([]string); ok {
			out = append(out, hops...)
		}
	}
	return out
}

// --- DNS ---

func parseResolvConf(s string) map[string]any {
	ns, search, opts := []string{}, []string{}, []string{}
	for _, l := range lines(s) {
		f := strings.Fields(l)
		if len(f) < 2 || strings.HasPrefix(f[0], "#") || strings.HasPrefix(f[0], ";") {
			continue
		}
		switch f[0] {
		case "nameserver":
			ns = append(ns, f[1])
		case "search", "domain":
			search = append(search, f[1:]...)
		case "options":
			opts = append(opts, f[1:]...)
		}
	}
	out := map[string]any{"nameservers": ns, "search": search}
	if len(opts) > 0 {
		out["options"] = opts
	}
	return out
}

// isStubResolver reports whether resolv.conf points only at a local stub
// such as systemd-resolved's 127.0.0.53, which hides the real servers.
func isStubResolver(ns []string) bool {
	if len(ns) == 0 {
		return false
	}
	for _, n := range ns {
		if !strings.HasPrefix(n, "127.") && n != "::1" {
			return false
		}
	}
	return true
}

// parseResolvectl reads "resolvectl dns": "Global: 1.1.1.1" and
// "Link 2 (eth0): 10.0.0.1 fe80::1%eth0".
func parseResolvectl(s string) map[string]any {
	global := []string{}
	links := map[string]any{}
	for _, l := range lines(s) {
		// IPv6 servers contain colons, so the label ends at the first ": ".
		var k, v string
		if i := strings.Index(l, ": "); i >= 0 {
			k, v = l[:i], l[i+2:]
		} else if t := strings.TrimSpace(l); strings.HasSuffix(t, ":") {
			k = strings.TrimSuffix(t, ":")
		} else {
			continue
		}
		servers := strings.Fields(v)
		k = strings.TrimSpace(k)
		if k == "Global" {
			global = append(global, servers...)
			continue
		}
		if i, j := strings.Index(k, "("), strings.LastIndex(k, ")"); i >= 0 && j > i {
			if len(servers) > 0 {
				links[k[i+1:j]] = servers
			}
		}
	}
	return map[string]any{"global": global, "links": links}
}

// --- Firewall ---

func parseFirewalld(s string) map[string]any {
	out := map[string]any{}
	ls := lines(s)
	if len(ls) == 0 {
		return out
	}
	head := strings.Fields(ls[0])
	if len(head) > 0 {
		out["zone"] = head[0]
	}
	rich := 0
	inRich := false
	for _, l := range ls[1:] {
		t := strings.TrimSpace(l)
		k, v, ok := strings.Cut(t, ":")
		if inRich && (!ok || strings.HasPrefix(t, "rule ")) {
			rich++
			continue
		}
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "target":
			out["target"] = v
		case "interfaces", "sources", "services", "ports", "protocols", "forward-ports", "source-ports":
			out[strings.ReplaceAll(k, "-", "_")] = strings.Fields(v)
		case "masquerade":
			out["masquerade"] = v == "yes"
		case "rich rules":
			inRich = true
			if v != "" {
				rich++
			}
		}
	}
	out["rich_rules"] = rich
	return out
}

func parseUFW(s string) map[string]any {
	out := map[string]any{}
	rules := []string{}
	inRules := false
	for _, l := range lines(s) {
		t := strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(t, "Status:"):
			out["status"] = strings.TrimSpace(strings.TrimPrefix(t, "Status:"))
		case strings.HasPrefix(t, "Default:"):
			out["default"] = strings.TrimSpace(strings.TrimPrefix(t, "Default:"))
		case strings.HasPrefix(t, "--"):
			inRules = true
		case inRules:
			rules = append(rules, strings.Join(strings.Fields(t), " "))
		}
	}
	out["rules"] = rules
	return out
}

func parseNft(s string) (map[string]any, error) {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(s), &doc); err != nil {
		return nil, fmt.Errorf("parse nft: %w", err)
	}
	tables, chains, rules := []string{}, 0, 0
	for _, o := range doc.Nftables {
		switch {
		case o["table"] != nil:
			var t struct{ Family, Name string }
			_ = json.Unmarshal(o["table"], &t)
			tables = append(tables, t.Family+" "+t.Name)
		case o["chain"] != nil:
			chains++
		case o["rule"] != nil:
			rules++
		}
	}
	return map[string]any{"tables": tables, "chains": chains, "rules": rules}, nil
}

// --- Listening sockets ---

func parseListening(s string) []map[string]any {
	out := []map[string]any{}
	for _, l := range lines(s) {
		f := strings.Fields(l)
		if len(f) < 5 {
			continue
		}
		addr, port := splitHostPort(f[4])
		m := map[string]any{"proto": f[0], "address": addr}
		if p, err := strconv.Atoi(port); err == nil {
			m["port"] = p
		} else {
			m["port"] = port
		}
		if len(f) > 6 {
			if procs := ssProcesses(strings.Join(f[6:], " ")); len(procs) > 0 {
				m["process"] = strings.Join(procs, ",")
			}
		}
		out = append(out, m)
	}
	sort.SliceStable(out, func(i, j int) bool {
		pi, _ := out[i]["port"].(int)
		pj, _ := out[j]["port"].(int)
		if pi != pj {
			return pi < pj
		}
		return out[i]["proto"].(string) < out[j]["proto"].(string)
	})
	return out
}

// splitHostPort splits ss addresses: 0.0.0.0:22, [::]:22, *:22,
// 127.0.0.53%lo:53.
func splitHostPort(s string) (host, port string) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return s, ""
	}
	host, port = s[:i], s[i+1:]
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	return host, port
}

// ssProcesses extracts process names from users:(("sshd",pid=1,fd=3),...).
func ssProcesses(s string) []string {
	var out []string
	for {
		i := strings.Index(s, `("`)
		if i < 0 {
			return out
		}
		s = s[i+2:]
		j := strings.Index(s, `"`)
		if j < 0 {
			return out
		}
		if name := s[:j]; !slices.Contains(out, name) {
			out = append(out, name)
		}
		s = s[j:]
	}
}

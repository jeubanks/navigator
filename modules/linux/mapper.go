package linux

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/topology"
)

// Commands the Mapper adds to the ones Collect runs.
const (
	CmdNeigh     = "ip -j neigh show"
	CmdBridgeFDB = "bridge -j fdb show"
	// CmdLLDP reads lldpd's neighbour table. json0 keeps every value in a
	// list, so one neighbour and many parse the same way.
	CmdLLDP = "lldpctl -f json0"
)

// mapCommands are what Map runs. Only hostname is required; the others
// fill what they can.
var mapCommands = []string{CmdHostname, CmdOSRelease, CmdAddrs, CmdLinkSpeeds, CmdNeigh, CmdRoutes4, CmdRoutes6, CmdBonding, CmdBridgeFDB}

// Map implements module.Mapper: interfaces, bonds, addresses, the
// neighbour (ARP/NDP) table, routes, Linux bridge FDBs and, when lldpd
// runs, LLDP neighbours.
func (m *Module) Map(ctx context.Context, env *module.Env) (*topology.Observations, error) {
	tr, err := hostTransport(ctx, env)
	if err != nil {
		return nil, err
	}
	r := newRunner(ctx, tr)
	sudo := boolVar(env.Target.Vars, "sudo") || env.Target.BecomeCredentials != ""
	lldp := CmdLLDP
	if sudo {
		lldp = sudoPrefix + CmdLLDP
	}
	r.prefetch(append(slices.Clone(mapCommands), lldp)...)
	host, err := r.ok(CmdHostname)
	if err != nil {
		return nil, err
	}
	o := &topology.Observations{
		Source: env.Target.Name,
		Seen:   time.Now().UTC(),
		Device: topology.DeviceInfo{Name: host, Role: topology.RoleHost, OS: "Linux"},
	}
	if out, err := r.ok(CmdOSRelease); err == nil {
		rel := parseOSRelease(out)
		o.Device.OS = firstNonEmptyStr(rel["NAME"], o.Device.OS)
		o.Device.Version = rel["VERSION_ID"]
	}
	warn := func(cmd string, err error) { env.Log.Debug("map: section unavailable", "command", cmd, "err", err) }
	if out, err := r.ok(CmdAddrs); err == nil {
		speeds, _ := r.ok(CmdLinkSpeeds)
		if err := mapInterfaces(o, out, speeds); err != nil {
			warn(CmdAddrs, err)
		}
	} else {
		warn(CmdAddrs, err)
	}
	if out, err := r.ok(CmdNeigh); err == nil {
		o.ARP, err = parseNeigh(out)
		if err != nil {
			warn(CmdNeigh, err)
		}
	}
	for _, c := range []struct{ cmd, family string }{{CmdRoutes4, "inet"}, {CmdRoutes6, "inet6"}} {
		if out, err := r.ok(c.cmd); err == nil {
			rs, err := parseRouteTable(c.family, out)
			if err != nil {
				warn(c.cmd, err)
			}
			o.Routes = append(o.Routes, rs...)
		}
	}
	if out, err := r.ok(CmdBonding); err == nil {
		o.LAGs = parseProcBonding(out)
	}
	if out, err := r.ok(CmdBridgeFDB); err == nil {
		o.FDB, err = parseBridgeFDB(out)
		if err != nil {
			warn(CmdBridgeFDB, err)
		}
	}
	if out, err := r.ok(lldp); err == nil {
		o.Neighbors, err = parseLLDP(out)
		if err != nil {
			warn(lldp, err)
		}
	} else {
		warn(lldp, err)
		// lldpd is optional; say something only when it runs but nav
		// cannot read it.
		if res := r.get(lldp); res.code != 127 && strings.Contains(res.stderr+res.stdout, "Permission denied") {
			o.Notes = append(o.Notes, "lldpctl: permission denied, so LLDP neighbours are missing; set vars.sudo or become_credentials, or add the user to the _lldpd group")
		}
	}
	return o, nil
}

// mapInterfaces fills interfaces, addresses and MACs from ip -j addr.
func mapInterfaces(o *topology.Observations, addrJSON, speeds string) error {
	var links []ipLink
	if err := json.Unmarshal([]byte(addrJSON), &links); err != nil {
		return fmt.Errorf("parse ip addr: %w", err)
	}
	sp := parseSpeeds(speeds)
	kind := map[string]string{}
	for _, l := range links {
		kind[l.Ifname] = l.kind()
	}
	for _, l := range links {
		i := topology.Interface{
			Name:    l.Ifname,
			Type:    l.kind(),
			MTU:     l.MTU,
			Running: strings.EqualFold(l.Operstate, "up") || slices.Contains(l.Flags, "LOWER_UP") && slices.Contains(l.Flags, "UP"),
			Parent:  l.Link,
		}
		if l.LinkType != "loopback" {
			i.MAC = topology.NormalizeMAC(l.Address)
		}
		if i.MAC != "" && i.MAC != "00:00:00:00:00:00" && !slices.Contains(o.Device.MACs, i.MAC) {
			o.Device.MACs = append(o.Device.MACs, i.MAC)
		}
		if l.Master != "" && kind[l.Master] == "bridge" {
			i.Bridge = l.Master
		}
		if s, err := strconv.Atoi(sp[l.Ifname]["speed"]); err == nil && s > 0 {
			i.Speed = int64(s) * 1_000_000
		}
		if d := sp[l.Ifname]["duplex"]; d != "" && d != "unknown" {
			i.Duplex = d
		}
		if l.Linkinfo != nil {
			switch l.Linkinfo.InfoKind {
			case "bond":
				i.Members = membersOf(links, l.Ifname)
			case "vlan":
				if id, ok := l.Linkinfo.InfoData["id"].(float64); ok {
					i.VLANID = int(id)
				}
			}
		}
		o.Interfaces = append(o.Interfaces, i)
		for _, a := range l.AddrInfo {
			if a.Local == "" || a.Scope == "host" {
				continue
			}
			p, err := netip.ParsePrefix(a.Local + "/" + strconv.Itoa(a.Prefixlen))
			if err != nil {
				continue
			}
			o.Addresses = append(o.Addresses, topology.Address{
				Address: p.String(), Network: p.Masked().String(), Interface: l.Ifname, Dynamic: a.Dynamic,
			})
		}
	}
	return nil
}

// parseNeigh reads ip -j neigh show.
func parseNeigh(s string) ([]topology.ARPEntry, error) {
	var rows []struct {
		Dst    string   `json:"dst"`
		Dev    string   `json:"dev"`
		LLAddr string   `json:"lladdr"`
		State  []string `json:"state"`
	}
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	if err := json.Unmarshal([]byte(s), &rows); err != nil {
		return nil, fmt.Errorf("parse ip neigh: %w", err)
	}
	var out []topology.ARPEntry
	for _, r := range rows {
		if r.Dst == "" {
			continue
		}
		failed := slices.ContainsFunc(r.State, func(st string) bool { return st == "FAILED" || st == "INCOMPLETE" })
		perm := slices.Contains(r.State, "PERMANENT") || slices.Contains(r.State, "NOARP")
		mac := topology.NormalizeMAC(r.LLAddr)
		out = append(out, topology.ARPEntry{
			IP: r.Dst, MAC: mac, Interface: r.Dev, Dynamic: !perm, Complete: mac != "" && !failed,
		})
	}
	return out, nil
}

// parseRouteTable reads ip -j route show for one family.
func parseRouteTable(family, s string) ([]topology.Route, error) {
	var rows []struct {
		Dst      string `json:"dst"`
		Gateway  string `json:"gateway"`
		Dev      string `json:"dev"`
		Protocol string `json:"protocol"`
		Scope    string `json:"scope"`
		Metric   int    `json:"metric"`
		Table    string `json:"table"`
		Type     string `json:"type"`
		Nexthops []struct {
			Gateway string `json:"gateway"`
			Dev     string `json:"dev"`
		} `json:"nexthops"`
	}
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	if err := json.Unmarshal([]byte(s), &rows); err != nil {
		return nil, fmt.Errorf("parse ip route: %w", err)
	}
	var out []topology.Route
	for _, r := range rows {
		if r.Type != "" && r.Type != "unicast" {
			continue
		}
		dst := r.Dst
		switch {
		case dst == "default" && family == "inet6":
			dst = "::/0"
		case dst == "default":
			dst = "0.0.0.0/0"
		case !strings.Contains(dst, "/"):
			if a, err := netip.ParseAddr(dst); err == nil {
				dst = netip.PrefixFrom(a, a.BitLen()).String()
			}
		}
		rt := topology.Route{
			Destination: dst, Gateway: r.Gateway, Interface: r.Dev, Distance: r.Metric, Active: true,
			Connected: r.Protocol == "kernel" && r.Scope == "link" && r.Gateway == "",
			Protocol:  r.Protocol, Table: r.Table,
		}
		for _, nh := range r.Nexthops {
			rt.Gateways = append(rt.Gateways, nh.Gateway)
		}
		if len(rt.Gateways) > 1 {
			rt.ECMP = true
		}
		if rt.Gateway == "" && len(rt.Gateways) > 0 {
			rt.Gateway = rt.Gateways[0]
		}
		out = append(out, rt)
	}
	return out, nil
}

// parseBridgeFDB reads bridge -j fdb show. Only entries a Linux bridge
// learned or owns count; "self" entries are the NIC's own filter list.
func parseBridgeFDB(s string) ([]topology.FDBEntry, error) {
	var rows []struct {
		MAC    string   `json:"mac"`
		Ifname string   `json:"ifname"`
		Master string   `json:"master"`
		VLAN   int      `json:"vlan"`
		Flags  []string `json:"flags"`
		State  string   `json:"state"`
	}
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	if err := json.Unmarshal([]byte(s), &rows); err != nil {
		return nil, fmt.Errorf("parse bridge fdb: %w", err)
	}
	var out []topology.FDBEntry
	for _, r := range rows {
		mac := topology.NormalizeMAC(r.MAC)
		if mac == "" || r.Master == "" || slices.Contains(r.Flags, "self") {
			continue
		}
		local := r.State == "permanent"
		out = append(out, topology.FDBEntry{
			MAC: mac, VLAN: r.VLAN, Interface: r.Ifname, Bridge: r.Master,
			Local: local, Dynamic: !local && r.State != "static",
		})
	}
	return out, nil
}

// parseLLDP reads lldpctl -f json0.
func parseLLDP(s string) ([]topology.Neighbor, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	type val struct {
		Type    string `json:"type"`
		Value   string `json:"value"`
		Enabled bool   `json:"enabled"`
	}
	var doc struct {
		LLDP []struct {
			Interface []struct {
				Name    string `json:"name"`
				Via     string `json:"via"`
				Chassis []struct {
					ID         []val `json:"id"`
					Name       []val `json:"name"`
					Descr      []val `json:"descr"`
					MgmtIP     []val `json:"mgmt-ip"`
					Capability []val `json:"capability"`
				} `json:"chassis"`
				Port []struct {
					ID    []val `json:"id"`
					Descr []val `json:"descr"`
				} `json:"port"`
			} `json:"interface"`
		} `json:"lldp"`
	}
	if err := json.Unmarshal([]byte(s), &doc); err != nil {
		return nil, fmt.Errorf("parse lldpctl: %w", err)
	}
	get := func(vs []val) val {
		if len(vs) == 0 {
			return val{}
		}
		return vs[0]
	}
	var out []topology.Neighbor
	for _, l := range doc.LLDP {
		for _, in := range l.Interface {
			n := topology.Neighbor{LocalInterface: in.Name, Methods: []string{strings.ToLower(firstNonEmptyStr(in.Via, "lldp"))}}
			if len(in.Chassis) > 0 {
				c := in.Chassis[0]
				n.Identity = get(c.Name).Value
				n.SystemDesc = get(c.Descr).Value
				if id := get(c.ID); id.Type == "mac" {
					n.MAC = topology.NormalizeMAC(id.Value)
				}
				for _, ip := range c.MgmtIP {
					a, err := netip.ParseAddr(ip.Value)
					switch {
					case err != nil:
					case a.Is4() && n.Address == "":
						n.Address = a.String()
					case a.Is6() && n.Address6 == "":
						n.Address6 = a.String()
					}
				}
				for _, cp := range c.Capability {
					if cp.Enabled {
						n.Capabilities = append(n.Capabilities, strings.ToLower(cp.Type))
					}
				}
				if strings.Contains(n.SystemDesc, "RouterOS") || strings.Contains(n.SystemDesc, "MikroTik") {
					n.Platform = "MikroTik"
				}
			}
			if len(in.Port) > 0 {
				p := in.Port[0]
				id := get(p.ID)
				switch id.Type {
				case "ifname", "local":
					n.RemoteInterface = id.Value
				default:
					n.RemoteInterface = firstNonEmptyStr(get(p.Descr).Value, id.Value)
				}
			}
			out = append(out, n)
		}
	}
	return out, nil
}

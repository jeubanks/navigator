package linux

import (
	"encoding/json"
	"strings"

	"github.com/jeubanks/navigator/pkg/topology"
)

// mergeBondState adds the LACP state from /proc/net/bonding to the bonds
// read from ip -d: per bond the LACP partner view, per member whether it
// is aggregated and the partner it sees.
func mergeBondState(bonds []map[string]any, lags []topology.LAG) {
	byName := map[string]topology.LAG{}
	for _, l := range lags {
		byName[l.Name] = l
	}
	for _, b := range bonds {
		l, ok := byName[b["name"].(string)]
		if !ok {
			continue
		}
		if l.MinLinks > 0 {
			b["min_links"] = l.MinLinks
		}
		if l.ActorSystem != "" && l.LACP() {
			b["actor_system"] = l.ActorSystem
		}
		members, _ := b["members"].([]map[string]any)
		for _, m := range members {
			for _, lm := range l.Members {
				if lm.Interface != m["name"] {
					continue
				}
				if lm.Aggregated != nil {
					m["aggregated"] = *lm.Aggregated
				}
				if l.LACP() {
					m["partner_system"] = lm.PartnerSystem
					m["partner_key"] = lm.PartnerKey
					m["actor_key"] = lm.ActorKey
				}
			}
		}
	}
}

// toMap turns a struct into generic facts through JSON, so tables can
// flatten it.
func toMap(v any) (map[string]any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	return m, json.Unmarshal(b, &m)
}

// sudoCommands may run under "sudo -n" when vars.sudo is true, because
// they need root to show everything. Nothing here changes the host.
var sudoCommands = map[string]bool{CmdFirewalld: true, CmdUFW: true, CmdNft: true, CmdListening: true}

// extended holds the best-effort sections: each is present, or has an
// entry in unavailable saying why not.
type extended struct {
	data        map[string]any
	unavailable map[string]string
}

func (e *extended) fail(section string, err error) {
	if err == nil {
		e.unavailable[section] = "no output"
		return
	}
	e.unavailable[section] = err.Error()
}

// gatherExtended collects OS, hardware, service, storage, user and network
// facts. A missing tool or a permission error loses one section, not the
// whole collection.
func gatherExtended(r *runner, sudo bool) *extended {
	wrap := func(cmd string) string {
		if sudo && sudoCommands[cmd] {
			return sudoPrefix + cmd
		}
		return cmd
	}
	// The package and firewall commands depend on the OS family and on
	// which units are active, which the caller has usually fetched already.
	family := ""
	if out, err := r.ok(CmdOSRelease); err == nil {
		family = osFamily(parseOSRelease(out))
	}
	units := parseUnits(r.get(CmdUnits))
	cmds := []string{CmdLscpu, CmdVirt, CmdSELinux, CmdTime, CmdSystemState, CmdServices,
		CmdServicesOnBoot, CmdBlockDevices, CmdDf, CmdDfInodes, CmdMounts, CmdPasswd, CmdLoginDefs,
		CmdAdminGroups, CmdWho, CmdUnits, CmdAddrs, CmdLinkSpeeds, CmdRoutes4, CmdRoutes6,
		CmdResolvConf, wrap(CmdListening), CmdBonding, CmdVRFs}
	cmds = append(cmds, routingCommands(units, wrap)...)
	if c := packageCommand(family); c != "" {
		cmds = append(cmds, c)
	}
	if c := firewallCommand(units); c != "" {
		cmds = append(cmds, wrap(c))
	}
	if units["systemd-resolved"] {
		cmds = append(cmds, CmdResolvectl)
	}
	r.prefetch(cmds...)

	e := &extended{data: map[string]any{}, unavailable: map[string]string{}}

	// OS and packages.
	if out, err := r.ok(CmdOSRelease); err != nil {
		e.fail("os", err)
	} else {
		e.data["os"] = osFacts(parseOSRelease(out))
	}
	if cmd := packageCommand(family); cmd == "" {
		e.unavailable["packages"] = "no known package manager for OS family " + quoteOr(family, "unknown")
	} else if n, err := parseCount(r.get(cmd), cmd); err != nil {
		e.fail("packages", err)
	} else {
		e.data["packages"] = map[string]any{"manager": packageManager(cmd), "count": n}
	}

	// CPU, virtualization, SELinux, time.
	if out, err := r.ok(CmdLscpu); err != nil {
		e.fail("cpu", err)
	} else {
		e.data["cpu"] = parseLscpu(out)
	}
	// systemd-detect-virt prints "none" and exits 1 on bare metal.
	if o := r.get(CmdVirt); o.err == nil && firstLine(o.stdout) != "" {
		e.data["virtualization"] = firstLine(o.stdout)
	} else {
		e.fail("virtualization", o.failure(CmdVirt))
	}
	if family == "rhel" {
		if out, err := r.ok(CmdSELinux); err != nil {
			e.fail("selinux", err)
		} else {
			e.data["selinux"] = strings.ToLower(out)
		}
	} else if o := r.get(CmdSELinux); o.err == nil && o.code == 0 {
		e.data["selinux"] = strings.ToLower(firstLine(o.stdout))
	}
	if out, err := r.ok(CmdTime); err != nil {
		e.fail("time", err)
	} else {
		e.data["time"] = timeFacts(parseKeyValues(out))
	}

	// Services. is-system-running exits non-zero when degraded.
	if out, err := r.ok(CmdServices); err != nil {
		e.fail("services", err)
	} else {
		svc := parseServices(out, r.get(CmdServicesOnBoot).stdout)
		if st := firstLine(r.get(CmdSystemState).stdout); st != "" {
			svc["system_state"] = st
		}
		e.data["services"] = svc
	}

	// Storage.
	if out, err := r.ok(CmdBlockDevices); err != nil {
		e.fail("block_devices", err)
	} else if devs, err := parseBlockDevices(out); err != nil {
		e.fail("block_devices", err)
	} else {
		e.data["block_devices"] = devs
	}
	// df exits 1 when one mount cannot be read (a stale NFS mount, say) but
	// still prints the rest, so take whatever it printed.
	if o := r.get(CmdDf); o.err != nil || strings.TrimSpace(o.stdout) == "" {
		e.fail("filesystems", o.failure(CmdDf))
	} else {
		e.data["filesystems"] = parseFilesystems(o.stdout, r.get(CmdDfInodes).stdout, r.get(CmdMounts).stdout)
	}

	// Users. getent group exits 2 when one of the groups does not exist.
	if out, err := r.ok(CmdPasswd); err != nil {
		e.fail("users", err)
	} else {
		e.data["users"] = parseUsers(out, r.get(CmdLoginDefs).stdout, r.get(CmdAdminGroups).stdout, r.get(CmdWho).stdout)
	}

	e.data["network"] = gatherNetwork(r, e, units, wrap)
	return e
}

func gatherNetwork(r *runner, e *extended, units map[string]bool, wrap func(string) string) map[string]any {
	net := map[string]any{}
	net["manager"] = networkManager(units)

	if out, err := r.ok(CmdAddrs); err != nil {
		e.fail("network.interfaces", err)
	} else if ifaces, bonds, vlans, bridges, err := networkLinks(out, r.get(CmdLinkSpeeds).stdout); err != nil {
		e.fail("network.interfaces", err)
	} else {
		net["interfaces"] = ifaces
		net["bonds"] = bonds
		net["vlans"] = vlans
		net["bridges"] = bridges
	}

	var routes []map[string]any
	for _, x := range []struct{ family, cmd string }{{"inet", CmdRoutes4}, {"inet6", CmdRoutes6}} {
		out, err := r.ok(x.cmd)
		if err == nil {
			var rs []map[string]any
			if rs, err = parseRoutes(x.family, out); err == nil {
				routes = append(routes, rs...)
			}
		}
		if err != nil {
			e.fail("network.routes."+x.family, err)
		}
	}
	if routes == nil {
		routes = []map[string]any{}
	}
	net["routes"] = routes
	net["default_gateways"] = defaultGateways(routes)

	if bonds, ok := net["bonds"].([]map[string]any); ok && len(bonds) > 0 {
		if out, err := r.ok(CmdBonding); err != nil {
			e.fail("network.bonds.lacp", err)
		} else {
			mergeBondState(bonds, parseProcBonding(out))
		}
	}
	var main4 []map[string]any
	for _, rt := range routes {
		if rt["family"] == "inet" {
			main4 = append(main4, rt)
		}
	}
	if m, err := toMap(gatherRouting(r, e, units, wrap, main4)); err == nil {
		net["routing"] = m
	}

	if out, err := r.ok(CmdResolvConf); err != nil {
		e.fail("network.dns", err)
	} else {
		dns := parseResolvConf(out)
		ns, _ := dns["nameservers"].([]string)
		if units["systemd-resolved"] || isStubResolver(ns) {
			if out, err := r.ok(CmdResolvectl); err != nil {
				e.fail("network.dns.resolved", err)
			} else {
				dns["resolved"] = parseResolvectl(out)
			}
		}
		net["dns"] = dns
	}

	net["firewall"] = gatherFirewall(r, e, units, wrap)

	if out, err := r.ok(wrap(CmdListening)); err != nil {
		e.unavailable["network.listening"] = sudoHint(err.Error())
	} else {
		net["listening"] = parseListening(out)
	}
	return net
}

func gatherFirewall(r *runner, e *extended, units map[string]bool, wrap func(string) string) map[string]any {
	fw := map[string]any{}
	var cmd string
	var parse func(string) (map[string]any, error)
	switch {
	case units["firewalld"]:
		fw["backend"], cmd = "firewalld", CmdFirewalld
		parse = func(s string) (map[string]any, error) { return parseFirewalld(s), nil }
	case units["ufw"]:
		fw["backend"], cmd = "ufw", CmdUFW
		parse = func(s string) (map[string]any, error) { return parseUFW(s), nil }
	case units["nftables"]:
		fw["backend"], cmd = "nftables", CmdNft
		parse = parseNft
	default:
		fw["backend"] = "none"
		fw["active"] = false
		return fw
	}
	fw["active"] = true
	out, err := r.ok(wrap(cmd))
	if err == nil {
		var rules map[string]any
		if rules, err = parse(out); err == nil {
			fw["rules"] = rules
			return fw
		}
	}
	msg := sudoHint(err.Error())
	if !strings.HasPrefix(wrap(cmd), "sudo ") {
		msg += " (reading firewall rules usually needs root: set vars.sudo: true, plus become_credentials if sudo wants a password)"
	}
	e.unavailable["network.firewall.rules"] = msg
	return fw
}

// sudoHint explains how to give nav a sudo password when sudo -n wanted one.
func sudoHint(msg string) string {
	if strings.Contains(msg, "a password is required") {
		msg += " (set become_credentials: password, keyring:<name> or ssh, or pass -K)"
	}
	return msg
}

// firewallCommand is the command that lists rules for the active firewall.
func firewallCommand(units map[string]bool) string {
	switch {
	case units["firewalld"]:
		return CmdFirewalld
	case units["ufw"]:
		return CmdUFW
	case units["nftables"]:
		return CmdNft
	}
	return ""
}

func quoteOr(s, def string) string {
	if s == "" {
		return def
	}
	return `"` + s + `"`
}

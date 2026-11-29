package linux

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/jeubanks/navigator/pkg/module"
)

// networkCommands are what networkChecks reads, for Check to prefetch.
func networkCommands(vars map[string]any, units map[string]bool) []string {
	cmds := []string{CmdAddrs, CmdLinkSpeeds, CmdRoutes4, CmdNeigh, CmdResolvConf, CmdNetSysctl, CmdRules4, CmdFQDN}
	if units["systemd-resolved"] {
		cmds = append(cmds, CmdResolvectl)
	}
	if units["NetworkManager"] {
		cmds = append(cmds, CmdNMDevices)
	}
	if n := counterSampleSeconds(vars); n > 0 {
		cmds = append(cmds, netCounterSample(n))
	}
	return cmds
}

func counterSampleSeconds(vars map[string]any) int {
	return min(max(intVar(vars, "net_counter_sample_s", defaultCounterSampleS), 0), maxCounterSampleS)
}

// networkChecks runs the Linux network misconfiguration checks. Each one
// skips on its own when the command it needs fails.
func networkChecks(r *runner, vars map[string]any, units map[string]bool) []module.CheckResult {
	ids := []string{"linux.default-route", "linux.addresses", "linux.links", "linux.mtu", "linux.if-errors", "linux.dns", "linux.hostname", "linux.rp-filter", "linux.ip-forwarding"}
	if units["NetworkManager"] {
		ids = append(ids, "linux.nm-drift")
	}
	out, err := r.ok(CmdAddrs)
	var h *hostNet
	if err == nil {
		h, err = newHostNet(out, r.get(CmdLinkSpeeds).stdout, stringsVar(vars, "net_ignore_interfaces"))
	}
	if err != nil {
		res := make([]module.CheckResult, len(ids))
		for i, id := range ids {
			res[i] = skip(id, "cannot read interfaces: "+err.Error())
		}
		return res
	}
	routesOK := true
	if out, err := r.ok(CmdRoutes4); err != nil {
		routesOK = false
	} else if strings.TrimSpace(out) != "" {
		if err := json.Unmarshal([]byte(out), &h.routes4); err != nil {
			routesOK = false
		}
	}
	if out, err := r.ok(CmdNeigh); err == nil && out != "" {
		_ = json.Unmarshal([]byte(out), &h.neigh)
	}

	// Second round: the probes that depend on what the first one found.
	var probeCmds []string
	var gwProbe, dnsCmd, nameCmd string
	if routesOK && boolVarDefault(vars, "net_probe_gateway", true) {
		gws, _, _ := defaultGatewaysOf(h.routes4)
		var addrs []string
		for _, g := range gws {
			if s := g.addr.String(); !slices.Contains(addrs, s) {
				addrs = append(addrs, s)
			}
		}
		if len(addrs) > 0 {
			gwProbe = gatewayProbe(addrs)
			probeCmds = append(probeCmds, gwProbe)
		}
	}
	dns := dnsInput{testName: strings.TrimSpace(strVar(vars, "net_dns_test_name"))}
	rcOut, rcErr := r.ok(CmdResolvConf)
	if rcErr == nil {
		dns.resolv = parseResolvConfRaw(rcOut)
		dns.stub = isStubResolver(dns.resolv.nameservers)
		if units["systemd-resolved"] || dns.stub {
			if out, err := r.ok(CmdResolvectl); err == nil {
				dns.resolved = resolvedServers(parseResolvectl(out))
			}
		}
		if boolVarDefault(vars, "net_dns_probe", true) {
			servers := probeable(append(append([]string{}, dns.resolv.nameservers...), dns.resolved...))
			if len(servers) > 0 {
				name := dns.testName
				if name == "" {
					name = "."
				}
				dnsCmd = dnsProbe(servers, name)
				probeCmds = append(probeCmds, dnsCmd)
			}
		}
	}
	if dns.testName != "" {
		nameCmd = dnsNameLookup(dns.testName)
		probeCmds = append(probeCmds, nameCmd)
	}
	r.prefetch(probeCmds...)

	var res []module.CheckResult
	if routesOK {
		var probe *probeResult
		if gwProbe != "" {
			if o := r.get(gwProbe); o.err == nil {
				p := parseGatewayProbe(o.stdout)
				probe = &p
			}
		}
		res = append(res, checkDefaultRoute(h, probe, boolVarDefault(vars, "net_require_default_route", true)))
	} else {
		res = append(res, skip("linux.default-route", "cannot read routes"))
	}
	res = append(res,
		checkAddresses(h),
		checkLinks(h, intVar(vars, "net_min_speed_mbps", defaultMinSpeedMbps)),
		checkMTU(h, intVar(vars, "net_expected_mtu", 0)),
	)

	window := counterSampleSeconds(vars)
	first, second := countersFromAddrs(h.links), map[string]linkCounters(nil)
	if window > 0 {
		if o := r.get(netCounterSample(window)); o.err == nil && o.code == 0 {
			if a, b, err := parseCounterSample(o.stdout); err == nil {
				first, second = a, b
			}
		}
	}
	res = append(res, checkErrors(first, second, h.ignored, floatVar(vars, "if_error_warn_pct", defaultIfErrorWarnPct), floatVar(vars, "if_drop_warn_pct", 0), window))

	if rcErr != nil {
		res = append(res, skip("linux.dns", "cannot read /etc/resolv.conf: "+rcErr.Error()))
	} else {
		if dnsCmd != "" {
			if o := r.get(dnsCmd); o.err == nil && o.code != 127 {
				dns.probe, dns.probed = parseDNSProbe(o.stdout), true
			}
		}
		if nameCmd != "" {
			o := r.get(nameCmd)
			dns.testOK = o.err == nil && o.code == 0 && strings.TrimSpace(o.stdout) != ""
			if !dns.testOK {
				if o.code == 2 {
					dns.testError = "no such name"
				} else if f := o.failure(nameCmd); f != nil {
					dns.testError = f.Error()
				}
			}
		}
		res = append(res, checkDNS(dns))
	}

	if o := r.get(CmdFQDN); o.err == nil && strings.TrimSpace(o.stdout) != "" {
		res = append(res, checkHostname(h, o.stdout))
	} else {
		res = append(res, skip("linux.hostname", "cannot read the hostname"))
	}
	sysctl := parseNetSysctl(r.get(CmdNetSysctl).stdout)
	rules := 0
	if out, err := r.ok(CmdRules4); err == nil {
		rules = customRules(out)
	}
	res = append(res,
		checkRPFilter(h, sysctl, rules),
		checkForwarding(h, sysctl, units, optBool(vars, "net_expect_forwarding")),
	)
	if units["NetworkManager"] {
		if out, err := r.ok(CmdNMDevices); err != nil {
			res = append(res, skip("linux.nm-drift", "cannot list NetworkManager devices: "+err.Error()))
		} else {
			res = append(res, checkNMDrift(h, out))
		}
	}
	return res
}

func strVar(vars map[string]any, key string) string {
	if v, ok := vars[key].(string); ok {
		return v
	}
	return ""
}

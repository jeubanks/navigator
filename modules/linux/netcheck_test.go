package linux

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/pkg/module"
)

// link builds one ip -j -d addr entry. addrs are "10.0.0.5/24" (global)
// strings.
func link(name, kind string, mtu int, flags string, extra map[string]any, addrs ...string) map[string]any {
	l := map[string]any{"ifname": name, "mtu": mtu, "flags": strings.Fields(flags), "link_type": "ether", "operstate": "UP"}
	if kind == "loopback" {
		l["link_type"] = "loopback"
	} else if kind != "" {
		l["linkinfo"] = map[string]any{"info_kind": kind}
	}
	var ai []map[string]any
	for _, a := range addrs {
		ip, plen, _ := strings.Cut(a, "/")
		fam := "inet"
		if strings.Contains(ip, ":") {
			fam = "inet6"
		}
		n := 0
		for _, c := range plen {
			n = n*10 + int(c-'0')
		}
		ai = append(ai, map[string]any{"family": fam, "local": ip, "prefixlen": n, "scope": "global"})
	}
	l["addr_info"] = ai
	for k, v := range extra {
		l[k] = v
	}
	return l
}

func mkNet(t *testing.T, speeds string, routes string, links ...map[string]any) *hostNet {
	t.Helper()
	b, _ := json.Marshal(links)
	h, err := newHostNet(string(b), speeds, nil)
	if err != nil {
		t.Fatal(err)
	}
	if routes != "" {
		if err := json.Unmarshal([]byte(routes), &h.routes4); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

const up = "BROADCAST MULTICAST UP LOWER_UP"

func expect(t *testing.T, r module.CheckResult, status module.Status, contains string) {
	t.Helper()
	if r.Status != status || !strings.Contains(r.Message, contains) {
		t.Errorf("%s = %s %q, want %s containing %q", r.ID, r.Status, r.Message, status, contains)
	}
}

func TestCheckDefaultRoute(t *testing.T) {
	eth := link("eth0", "", 1500, up, nil, "10.0.0.5/24")
	for _, tc := range []struct {
		name, routes string
		neigh        string
		probe        *probeResult
		require      bool
		status       module.Status
		msg          string
	}{
		{"ok", `[{"dst":"default","gateway":"10.0.0.1","dev":"eth0","metric":100}]`, `[{"dst":"10.0.0.1","dev":"eth0","state":["REACHABLE"]}]`, nil, true, module.StatusPass, "default via 10.0.0.1 dev eth0"},
		{"none", `[{"dst":"10.0.0.0/24","dev":"eth0","scope":"link"}]`, "", nil, true, module.StatusWarn, "no IPv4 default route"},
		{"none not required", `[]`, "", nil, false, module.StatusPass, "not required"},
		{"outside subnet", `[{"dst":"default","gateway":"10.0.1.1","dev":"eth0"}]`, "", nil, true, module.StatusFail, "not in any subnet on eth0"},
		{"onlink outside subnet", `[{"dst":"default","gateway":"10.0.1.1","dev":"eth0","flags":["onlink"]}]`, "", nil, true, module.StatusPass, "default via"},
		{"own address", `[{"dst":"default","gateway":"10.0.0.5","dev":"eth0"}]`, "", nil, true, module.StatusFail, "this host's own address"},
		{"arp failed", `[{"dst":"default","gateway":"10.0.0.1","dev":"eth0"}]`, `[{"dst":"10.0.0.1","dev":"eth0","state":["FAILED"]}]`, nil, true, module.StatusFail, "does not answer ARP"},
		{"probe silent", `[{"dst":"default","gateway":"10.0.0.1","dev":"eth0"}]`, "", &probeResult{ping: map[string]int{"10.0.0.1": 1}, neigh: []neighRow{}}, true, module.StatusWarn, "answers neither ping nor ARP"},
		{"probe ping only fails", `[{"dst":"default","gateway":"10.0.0.1","dev":"eth0"}]`, "", &probeResult{ping: map[string]int{"10.0.0.1": 1}, neigh: []neighRow{{Dst: "10.0.0.1", Dev: "eth0", State: []string{"REACHABLE"}}}}, true, module.StatusPass, ""},
		{"same metric", `[{"dst":"default","gateway":"10.0.0.1","dev":"eth0","metric":100},{"dst":"default","gateway":"10.0.0.2","dev":"eth0","metric":100}]`, "", nil, true, module.StatusWarn, "share metric 100"},
		{"different metrics", `[{"dst":"default","gateway":"10.0.0.1","dev":"eth0","metric":100},{"dst":"default","gateway":"10.0.0.2","dev":"eth0","metric":600}]`, "", nil, true, module.StatusPass, ""},
		{"down interface", `[{"dst":"default","gateway":"10.0.9.1","dev":"eth1"}]`, "", nil, true, module.StatusFail, "eth1 is down"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := mkNet(t, "", tc.routes, eth, link("eth1", "", 1500, "BROADCAST MULTICAST UP", nil, "10.0.9.5/24"))
			if tc.neigh != "" {
				_ = json.Unmarshal([]byte(tc.neigh), &h.neigh)
			}
			expect(t, checkDefaultRoute(h, tc.probe, tc.require), tc.status, tc.msg)
		})
	}
}

func TestParseGatewayProbe(t *testing.T) {
	p := parseGatewayProbe("ping 10.0.0.1 1\nping 10.0.0.2 0\n[{\"dst\":\"10.0.0.1\",\"dev\":\"eth0\",\"state\":[\"FAILED\"]}]\n")
	if p.ping["10.0.0.1"] != 1 || p.ping["10.0.0.2"] != 0 || neighState(p.neigh, "10.0.0.1", "eth0") != "FAILED" {
		t.Errorf("probe = %+v", p)
	}
}

func TestCheckAddresses(t *testing.T) {
	expect(t, checkAddresses(mkNet(t, "", "",
		link("eth0", "", 1500, up, nil, "10.0.0.5/24"),
		link("eth1", "", 1500, up, nil, "10.0.0.5/24"))), module.StatusFail, "10.0.0.5 is on both eth0 and eth1")
	expect(t, checkAddresses(mkNet(t, "", "",
		link("eth0", "", 1500, up, nil, "10.0.0.5/24"),
		link("eth1", "", 1500, up, nil, "10.0.0.130/25"))), module.StatusWarn, "10.0.0.5/24 on eth0 overlaps 10.0.0.130/25 on eth1")
	// A VIP /32 and a loopback never overlap; neither do addresses in different VRFs.
	expect(t, checkAddresses(mkNet(t, "", "",
		link("lo", "loopback", 65536, "LOOPBACK UP LOWER_UP", nil, "10.0.0.5/32"),
		link("eth0", "", 1500, up, nil, "10.0.0.5/24"),
		link("eth1", "", 1500, up, nil, "10.0.0.9/32"),
		link("red", "vrf", 65575, up, nil),
		link("eth2", "", 1500, up, map[string]any{"master": "red"}, "10.0.0.6/24"))), module.StatusPass, "no duplicates")
}

func TestCheckLinks(t *testing.T) {
	speeds := "/sys/class/net/eth0/speed:100\n/sys/class/net/eth0/duplex:half\n/sys/class/net/eno1/speed:10000\n/sys/class/net/eno1/duplex:full\n"
	r := checkLinks(mkNet(t, speeds, "",
		link("eth0", "", 1500, up, nil, "10.0.0.5/24"),
		link("eth1", "", 1500, "NO-CARRIER BROADCAST MULTICAST UP", map[string]any{"operstate": "DOWN"}, "10.0.1.5/24"),
		link("eth2", "", 1500, "BROADCAST MULTICAST", nil, "10.0.2.5/24"),
		link("eth3", "", 1500, "NO-CARRIER BROADCAST MULTICAST UP", nil), // spare port: not judged
		link("eno1", "", 9000, up, map[string]any{"master": "bond0"}),
		link("bond0", "bond", 9000, up, nil, "10.0.3.5/24"),
	), 1000)
	if r.Status != module.StatusFail {
		t.Errorf("status = %s", r.Status)
	}
	for _, want := range []string{"eth0 runs half duplex", "eth0 links at 100 Mb/s, below 1000", "eth1 is up but has no link (down)", "eth2 has addresses but is administratively down"} {
		if !strings.Contains(r.Message, want) {
			t.Errorf("message %q lacks %q", r.Message, want)
		}
	}
	if strings.Contains(r.Message, "eth3") || strings.Contains(r.Message, "eno1") {
		t.Errorf("judged an unused port or healthy member: %q", r.Message)
	}
	// min speed 0 turns the speed check off.
	if r := checkLinks(mkNet(t, "/sys/class/net/eth0/speed:100\n", "", link("eth0", "", 1500, up, nil, "10.0.0.5/24")), 0); r.Status != module.StatusPass {
		t.Errorf("speed check off: %s %q", r.Status, r.Message)
	}
}

func TestCheckMTU(t *testing.T) {
	expect(t, checkMTU(mkNet(t, "", "",
		link("eth0", "", 1500, up, nil),
		link("eth0.20", "vlan", 9000, up, map[string]any{"link": "eth0"}, "10.0.0.5/24")), 0), module.StatusFail, "eth0.20 has MTU 9000, above 1500 on its parent eth0")
	expect(t, checkMTU(mkNet(t, "", "",
		link("br0", "bridge", 9000, up, nil, "10.0.0.5/24"),
		link("eth0", "", 9000, up, map[string]any{"master": "br0"}),
		link("eth1", "", 1500, up, map[string]any{"master": "br0"})), 0), module.StatusFail, "bridge br0 has MTU 9000, above 1500 on its port eth1")
	expect(t, checkMTU(mkNet(t, "", "",
		link("bond0", "bond", 9000, up, nil, "10.0.0.5/24"),
		link("eth0", "", 1500, up, map[string]any{"master": "bond0"})), 0), module.StatusWarn, "bond member eth0 has MTU 1500, bond bond0 has 9000")
	expect(t, checkMTU(mkNet(t, "", "", link("eth0", "", 1500, up, nil, "10.0.0.5/24")), 9000), module.StatusWarn, "eth0 has MTU 1500, expected 9000")
	expect(t, checkMTU(mkNet(t, "", "", link("eth0", "", 9000, up, nil, "10.0.0.5/24")), 9000), module.StatusPass, "MTUs consistent (9000)")
}

func TestCheckErrors(t *testing.T) {
	mk := func(rxPkts, rxErr, rxDrop, carrier, coll uint64) map[string]linkCounters {
		c := linkCounters{Ifname: "eth0", LinkType: "ether"}
		c.Stats64 = &struct {
			Rx counterSet `json:"rx"`
			Tx counterSet `json:"tx"`
		}{Rx: counterSet{Packets: rxPkts, Errors: rxErr, Dropped: rxDrop}, Tx: counterSet{Packets: rxPkts, Carrier: carrier, Collision: coll}}
		return map[string]linkCounters{"eth0": c}
	}
	none := func(string) bool { return false }
	expect(t, checkErrors(mk(100000, 0, 50000, 0, 0), mk(101000, 0, 50500, 0, 0), none, 0.1, 0, 2), module.StatusPass, "none rising over 2s")
	expect(t, checkErrors(mk(100000, 0, 50000, 0, 0), nil, none, 0.1, 1, 2), module.StatusWarn, "of packets dropped")
	expect(t, checkErrors(mk(1000, 10, 0, 0, 0), nil, none, 0.1, 0, 2), module.StatusWarn, "eth0: 0.50% of packets had errors")
	expect(t, checkErrors(mk(1000000, 1, 0, 0, 0), mk(1000100, 4, 0, 0, 0), none, 0.1, 0, 2), module.StatusWarn, "errors rising, +3 in 2s")
	expect(t, checkErrors(mk(1000000, 0, 0, 5, 0), mk(1000100, 0, 0, 7, 0), none, 0.1, 0, 2), module.StatusWarn, "carrier errors rising")
	expect(t, checkErrors(mk(1000000, 0, 0, 0, 9), nil, none, 0.1, 0, 2), module.StatusWarn, "9 collisions")
	expect(t, checkErrors(mk(1000, 10, 0, 0, 0), nil, func(string) bool { return true }, 0.1, 0, 2), module.StatusPass, "")
}

func TestParseCounterSample(t *testing.T) {
	a, b, err := parseCounterSample(`[{"ifname":"eth0","stats64":{"rx":{"packets":1,"errors":2,"crc_errors":2},"tx":{"packets":3}}}]
[{"ifname":"eth0","stats64":{"rx":{"packets":5,"errors":4},"tx":{"packets":6}}}]`)
	if err != nil || a["eth0"].Stats64.Rx.CRC != 2 || b["eth0"].Stats64.Rx.Errors != 4 {
		t.Errorf("a=%+v b=%+v err=%v", a, b, err)
	}
	if _, b, err := parseCounterSample(`[{"ifname":"eth0","stats64":{"rx":{},"tx":{}}}]`); err != nil || b != nil {
		t.Errorf("cut short: %v %v", b, err)
	}
}

func TestCheckDNS(t *testing.T) {
	rc := parseResolvConfRaw
	expect(t, checkDNS(dnsInput{resolv: rc("search example.com\n")}), module.StatusFail, "no nameserver")
	expect(t, checkDNS(dnsInput{resolv: rc("nameserver 1.1.1.1\nnameserver 1.0.0.1\nnameserver 9.9.9.9\nnameserver 8.8.8.8\n")}), module.StatusWarn, "only the first 3 are used (8.8.8.8 ignored)")
	expect(t, checkDNS(dnsInput{resolv: rc("nameserver 10.0.0.1\ndomain a.example\nsearch b.example b.example\n")}), module.StatusWarn, "both domain and search")
	expect(t, checkDNS(dnsInput{resolv: rc("nameserver 10.0.0.1\nsearch b.example b.example\n")}), module.StatusWarn, "search domain b.example listed twice")
	expect(t, checkDNS(dnsInput{resolv: rc("nameserver 10.0.0.1\nsearch a b c d e f g\n")}), module.StatusWarn, "7 search domains")
	expect(t, checkDNS(dnsInput{resolv: rc("nameserver 127.0.0.53\n"), stub: true, resolved: []string{}}), module.StatusFail, "no upstream DNS servers")
	ns2 := rc("nameserver 10.0.0.1\nnameserver 10.0.0.2\n")
	expect(t, checkDNS(dnsInput{resolv: ns2, probed: true, probe: []dnsAnswer{{"10.0.0.1", -1}, {"10.0.0.2", -1}}}), module.StatusFail, "no DNS server answers: 10.0.0.1, 10.0.0.2")
	expect(t, checkDNS(dnsInput{resolv: ns2, probed: true, probe: []dnsAnswer{{"10.0.0.1", 0}, {"10.0.0.2", 5}}}), module.StatusWarn, "10.0.0.2 REFUSED")
	expect(t, checkDNS(dnsInput{resolv: ns2, probed: true, probe: []dnsAnswer{{"10.0.0.1", 0}, {"10.0.0.2", 3}}}), module.StatusPass, "2 nameserver(s), all answering")
	expect(t, checkDNS(dnsInput{resolv: ns2, testName: "intranet.example", testError: "no such name"}), module.StatusFail, "cannot resolve intranet.example (no such name)")
	expect(t, checkDNS(dnsInput{resolv: ns2, testName: "intranet.example", testOK: true}), module.StatusPass, "intranet.example resolves")
}

func TestDNSProbeWire(t *testing.T) {
	q := dnsQuery("example.com")
	want := []byte{0x6e, 0x61, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 6, 0, 1}
	if string(q) != string(want) {
		t.Errorf("query = %v", q)
	}
	if got := octal([]byte{0, 'a', 255}); got != `\000\141\377` {
		t.Errorf("octal = %s", got)
	}
	cmd := dnsProbe([]string{"10.0.0.1", "2001:db8::53"}, ".")
	if !strings.Contains(cmd, "q 10.0.0.1 & q 2001:db8::53 & wait'") || strings.Count(cmd, "'") != 2 {
		t.Errorf("probe = %s", cmd)
	}
	got := parseDNSProbe("6e618180 10.0.0.1\n6e618182 10.0.0.2\n 10.0.0.3\n12348180 10.0.0.4\n6e610100 10.0.0.5\n")
	codes := map[string]int{}
	for _, a := range got {
		codes[a.server] = a.rcode
	}
	// 10.0.0.4 answered with someone else's ID, 10.0.0.5 sent a query, not a reply.
	if codes["10.0.0.1"] != 0 || codes["10.0.0.2"] != 2 || codes["10.0.0.3"] != -1 || codes["10.0.0.4"] != -1 || codes["10.0.0.5"] != -1 {
		t.Errorf("codes = %v", codes)
	}
	if p := probeable([]string{"10.0.0.1", "1.1.1.1#cloudflare-dns.com", "fe80::1%eth0", "10.0.0.1", "dns.example"}); strings.Join(p, ",") != "10.0.0.1,1.1.1.1" {
		t.Errorf("probeable = %v", p)
	}
}

func TestCheckHostname(t *testing.T) {
	h := mkNet(t, "", "", link("eth0", "", 1500, up, nil, "10.0.0.5/24"))
	expect(t, checkHostname(h, "web-1.example\n10.0.0.5 STREAM web-1.example\n"), module.StatusPass, "web-1.example resolves to 10.0.0.5")
	expect(t, checkHostname(h, "web-1.example\n10.0.0.99 STREAM web-1.example\n"), module.StatusFail, "resolves to 10.0.0.99, not an address of this host")
	expect(t, checkHostname(h, "web-1.example\n127.0.1.1 STREAM web-1.example\n"), module.StatusWarn, "resolves only to 127.0.1.1")
	expect(t, checkHostname(h, "web-1\n"), module.StatusWarn, "web-1 does not resolve")
}

func TestCheckRPFilterAndForwarding(t *testing.T) {
	h := mkNet(t, "", "",
		link("eth0", "", 1500, up, nil, "10.0.0.5/24"),
		link("eth1", "", 1500, up, nil, "10.1.0.5/24"),
		link("docker0", "bridge", 1500, up, nil, "172.17.0.1/16"))
	sys := parseNetSysctl("/proc/sys/net/ipv4/ip_forward:1\n/proc/sys/net/ipv6/conf/all/forwarding:0\n/proc/sys/net/ipv4/conf/all/rp_filter:0\n/proc/sys/net/ipv4/conf/eth1/rp_filter:1\n")
	expect(t, checkRPFilter(h, sys, 0), module.StatusWarn, "strict rp_filter on eth1")
	expect(t, checkRPFilter(h, sys, 2), module.StatusPass, "2 policy routing rule(s)")
	sys["ipv4/conf/eth1/rp_filter"] = 2
	expect(t, checkRPFilter(h, sys, 0), module.StatusPass, "loose or off")

	expect(t, checkForwarding(h, sys, nil, nil), module.StatusPass, "expected with docker0")
	plain := mkNet(t, "", "", link("eth0", "", 1500, up, nil, "10.0.0.5/24"))
	expect(t, checkForwarding(plain, sys, nil, nil), module.StatusWarn, "no routing daemon")
	no, yes := false, true
	expect(t, checkForwarding(h, sys, nil, &no), module.StatusWarn, "not expected to route")
	sys["ipv4/ip_forward"] = 0
	expect(t, checkForwarding(plain, sys, nil, &yes), module.StatusWarn, "expected to route")
	expect(t, checkForwarding(plain, sys, nil, nil), module.StatusPass, "IP forwarding off")
	if got := customRules(`[{"priority":0,"src":"all","table":"local"},{"priority":100,"src":"10.1.0.0/24","table":"200"},{"priority":32766,"src":"all","table":"main"}]`); got != 1 {
		t.Errorf("customRules = %d", got)
	}
}

func TestCheckNMDrift(t *testing.T) {
	h := mkNet(t, "", "", link("eth1", "", 1500, up, nil, "10.0.1.5/24"))
	out := "eth0:ethernet:connected:Wired\\: office\neth1:ethernet:unmanaged:--\neth2:ethernet:connected (externally):eth2\ndocker0:bridge:connected (externally):docker0\nbond0:bond:connecting (getting IP configuration):bond0\nlo:loopback:connected (externally):lo\n"
	r := checkNMDrift(h, out)
	if r.Status != module.StatusWarn || !strings.Contains(r.Message, "eth2 (ethernet) is configured outside NetworkManager") || !strings.Contains(r.Message, "bond0 is stuck connecting") || strings.Contains(r.Message, "docker0") {
		t.Errorf("%s %q", r.Status, r.Message)
	}
	if f := splitNMCLI(`eth0:ethernet:connected:Wired\: office`); len(f) != 4 || f[3] != "Wired: office" {
		t.Errorf("split = %q", f)
	}
	expect(t, checkNMDrift(h, "eth1:ethernet:unmanaged:--\n"), module.StatusPass, "unmanaged by choice: eth1")
}

func TestNetworkVars(t *testing.T) {
	vars := map[string]any{"net_counter_sample_s": 99, "net_ignore_interfaces": []any{"wl*", "eno2"}, "net_min_speed_mbps": 100.0}
	if counterSampleSeconds(vars) != maxCounterSampleS || intVar(vars, "net_min_speed_mbps", 0) != 100 {
		t.Error("int vars")
	}
	h := &hostNet{ignore: stringsVar(vars, "net_ignore_interfaces")}
	if !h.ignored("wlp2s0") || !h.ignored("eno2") || h.ignored("eno1") {
		t.Error("ignore patterns")
	}
	if strings.Join(stringsVar(map[string]any{"x": "a, b"}, "x"), "|") != "a|b" {
		t.Error("string list var")
	}
}

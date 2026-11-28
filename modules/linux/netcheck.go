package linux

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/jeubanks/navigator/pkg/module"
)

// Commands the network misconfiguration checks add. All are read-only.
// The gateway probe sends two pings to each default gateway and the DNS
// probe one query to each resolver; vars turn both off.
const (
	// CmdNetSysctl reads forwarding and reverse path filter settings.
	CmdNetSysctl = "grep -sH . /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv6/conf/all/forwarding /proc/sys/net/ipv4/conf/*/rp_filter; true"
	// CmdRules4 lists IPv4 policy routing rules.
	CmdRules4 = "ip -j -4 rule show"
	// CmdFQDN prints the host's FQDN, then what it resolves to.
	CmdFQDN = `h=$(timeout 5 hostname -f 2>/dev/null || hostname); echo "$h"; timeout 5 getent ahosts "$h"`
	// CmdNMDevices lists NetworkManager's devices and their state.
	CmdNMDevices = "nmcli -t -f DEVICE,TYPE,STATE,CONNECTION device status"
)

// Defaults for the network checks. Targets and access profiles override
// them through vars (see examples/inventory.yaml).
const (
	defaultMinSpeedMbps    = 1000
	defaultIfErrorWarnPct  = 0.1 // errors per packet, like the switch modules
	defaultCounterSampleS  = 2   // seconds between two counter reads
	maxCounterSampleS      = 30
	resolvConfMaxServers   = 3 // glibc reads only the first three
	resolvConfMaxSearch    = 6 // the limit before glibc 2.26
	dnsProbeTimeoutSeconds = 3
)

// netCounterSample reads every interface's counters twice, seconds apart,
// so the checks can tell whether errors are still rising.
func netCounterSample(seconds int) string {
	return fmt.Sprintf("ip -j -s -s link show; sleep %d; ip -j -s -s link show", seconds)
}

// gatewayProbe pings each gateway twice, then prints the neighbour table,
// which the pings have just refreshed.
func gatewayProbe(gws []string) string {
	var b strings.Builder
	b.WriteString("for g in")
	for _, g := range gws {
		b.WriteString(" " + g)
	}
	b.WriteString(`; do ping -n -c 2 -W 1 -q "$g" >/dev/null 2>&1; echo "ping $g $?"; done; ip -j neigh show`)
	return b.String()
}

// dnsProbe sends one DNS query for name (type SOA, recursion desired) to
// each server over UDP with bash's /dev/udp, and prints the first four
// bytes of each reply (ID and flags) as hex, then the server. A server
// that does not answer prints an empty reply. It needs no dig or
// nslookup, which minimal installs lack.
func dnsProbe(servers []string, name string) string {
	q := octal(dnsQuery(name))
	var b strings.Builder
	fmt.Fprintf(&b, `bash -c 'q(){ r=$( ( exec 3<>"/dev/udp/$1/53" && printf "%s" >&3 && timeout %d dd bs=4096 count=1 <&3 2>/dev/null ) | od -An -tx1 -N4 | tr -d " \n"); echo "$r $1"; };`, q, dnsProbeTimeoutSeconds)
	for _, s := range servers {
		b.WriteString(" q " + s + " &")
	}
	b.WriteString(" wait'")
	return b.String()
}

// dnsProbeID is the query ID dnsQuery uses ("na").
const dnsProbeID = "6e61"

// dnsQuery is a DNS query for name, type SOA, with recursion desired.
func dnsQuery(name string) []byte {
	q := []byte{0x6e, 0x61, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(strings.Trim(name, "."), ".") {
		if l == "" || len(l) > 63 {
			continue
		}
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	return append(q, 0, 0, 6, 0, 1)
}

// octal writes b as printf octal escapes, which every printf takes.
func octal(b []byte) string {
	var s strings.Builder
	for _, c := range b {
		fmt.Fprintf(&s, `\%03o`, c)
	}
	return s.String()
}

// dnsNameLookup resolves name through the system resolver (nsswitch).
func dnsNameLookup(name string) string {
	return "timeout 5 getent ahosts " + shellQuote(name)
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// --- Parsed state ---

type neighRow struct {
	Dst    string   `json:"dst"`
	Dev    string   `json:"dev"`
	LLAddr string   `json:"lladdr"`
	State  []string `json:"state"`
}

// hostNet is what the network checks read: interfaces and routes, plus
// the optional probes.
type hostNet struct {
	links   []ipLink
	byName  map[string]*ipLink
	speeds  map[string]map[string]string
	routes4 []ipRoute
	neigh   []neighRow
	ignore  []string
}

func newHostNet(addrJSON, speeds string, ignore []string) (*hostNet, error) {
	var links []ipLink
	if err := json.Unmarshal([]byte(addrJSON), &links); err != nil {
		return nil, fmt.Errorf("parse ip addr: %w", err)
	}
	h := &hostNet{links: links, byName: map[string]*ipLink{}, speeds: parseSpeeds(speeds), ignore: ignore}
	for i := range h.links {
		h.byName[h.links[i].Ifname] = &h.links[i]
	}
	return h, nil
}

// ignored reports whether vars.net_ignore_interfaces names the interface
// (shell patterns such as "wl*").
func (h *hostNet) ignored(name string) bool {
	for _, p := range h.ignore {
		if ok, _ := path.Match(p, name); ok || p == name {
			return true
		}
	}
	return false
}

func (l *ipLink) up() bool      { return slices.Contains(l.Flags, "UP") }
func (l *ipLink) carrier() bool { return slices.Contains(l.Flags, "LOWER_UP") }

// physical reports whether l is a NIC: an Ethernet link with no software
// link kind.
func (l *ipLink) physical() bool {
	return l.LinkType == "ether" && (l.Linkinfo == nil || l.Linkinfo.InfoKind == "")
}

// globalAddrs are l's addresses other than host and link scope.
func (l *ipLink) globalAddrs() []netip.Prefix {
	var out []netip.Prefix
	for _, a := range l.AddrInfo {
		if a.Local == "" || a.Scope == "host" || a.Scope == "link" {
			continue
		}
		if p, err := netip.ParsePrefix(a.Local + "/" + strconv.Itoa(a.Prefixlen)); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// vrf is the VRF the link is enslaved to, or "" for the default VRF.
func (h *hostNet) vrf(l *ipLink) string {
	if m := h.byName[l.Master]; m != nil && m.Linkinfo != nil && m.Linkinfo.InfoKind == "vrf" {
		return m.Ifname
	}
	return ""
}

// masterKind is the link kind of l's master (bond, bridge, vrf...).
func (h *hostNet) masterKind(l *ipLink) string {
	if m := h.byName[l.Master]; m != nil {
		return m.kind()
	}
	return ""
}

// children are the links stacked on name: VLANs, macvlans and the like.
func (h *hostNet) children(name string) []*ipLink {
	var out []*ipLink
	for i := range h.links {
		if h.links[i].Link == name {
			out = append(out, &h.links[i])
		}
	}
	return out
}

func (h *hostNet) members(master string) []*ipLink {
	var out []*ipLink
	for i := range h.links {
		if h.links[i].Master == master {
			out = append(out, &h.links[i])
		}
	}
	return out
}

// containerNet reports whether an interface belongs to a container,
// virtualization or overlay network, which carries local traffic and
// explains IP forwarding.
func containerNet(name string) bool {
	for _, p := range []string{"docker", "br-", "virbr", "cni", "podman", "flannel", "cali", "vxlan.calico", "tunl", "kube-", "lxcbr", "lxdbr", "cilium", "weave", "veth", "vnet", "tap", "fwbr", "fwpr", "fwln"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// verdict collects problems and keeps the worst status.
type verdict struct {
	status module.Status
	notes  []string
}

func newVerdict() *verdict { return &verdict{status: module.StatusPass} }

func (v *verdict) add(s module.Status, msg string) {
	if rankStatus(s) > rankStatus(v.status) {
		v.status = s
	}
	v.notes = append(v.notes, msg)
}

func rankStatus(s module.Status) int {
	return map[module.Status]int{module.StatusPass: 0, module.StatusSkip: 1, module.StatusWarn: 2, module.StatusFail: 3, module.StatusError: 4}[s]
}

func (v *verdict) result(id, ok string, details map[string]any) module.CheckResult {
	r := module.CheckResult{ID: id, Status: v.status, Details: details}
	if len(v.notes) > 0 {
		r.Message = strings.Join(v.notes, "; ")
		if r.Details == nil {
			r.Details = map[string]any{}
		}
		r.Details["problems"] = v.notes
	} else {
		r.Message = ok
	}
	return r
}

func skip(id, msg string) module.CheckResult {
	return module.CheckResult{ID: id, Status: module.StatusSkip, Message: msg}
}

// --- Default route and gateway ---

type probeResult struct {
	ping  map[string]int // gateway to ping's exit code
	neigh []neighRow
}

func parseGatewayProbe(s string) probeResult {
	p := probeResult{ping: map[string]int{}}
	var rest []string
	for _, l := range strings.Split(s, "\n") {
		if f := strings.Fields(l); len(f) == 3 && f[0] == "ping" {
			if n, err := strconv.Atoi(f[2]); err == nil {
				p.ping[f[1]] = n
			}
			continue
		}
		rest = append(rest, l)
	}
	_ = json.Unmarshal([]byte(strings.Join(rest, "\n")), &p.neigh)
	return p
}

type gateway struct {
	addr   netip.Addr
	dev    string
	onlink bool
	metric int
}

// defaultGatewaysOf returns the IPv4 default routes' gateways, and how
// many default routes there are at each metric.
func defaultGatewaysOf(routes []ipRoute) (gws []gateway, defaults int, byMetric map[int]int) {
	byMetric = map[int]int{}
	for _, r := range routes {
		if r.Dst != "default" || (r.Type != "" && r.Type != "unicast") {
			continue
		}
		defaults++
		m := 0
		if r.Metric != nil {
			m = *r.Metric
		}
		byMetric[m]++
		onlink := slices.Contains(r.Flags, "onlink")
		add := func(gw, dev string, hopFlags []string) {
			a, err := netip.ParseAddr(gw)
			if err != nil {
				return
			}
			gws = append(gws, gateway{addr: a, dev: dev, onlink: onlink || slices.Contains(hopFlags, "onlink"), metric: m})
		}
		if r.Gateway != "" {
			add(r.Gateway, r.Dev, nil)
		}
		for _, h := range r.Nexthops {
			add(h.Gateway, h.Dev, h.Flags)
		}
	}
	return gws, defaults, byMetric
}

// checkDefaultRoute fails when a default gateway is not on a connected
// subnet of its interface, is one of the host's own addresses, sits on a
// down interface, or does not answer ARP; warns when there is no IPv4
// default route (unless net_require_default_route is false), when two
// default routes share the lowest metric, and when a gateway answers
// neither ARP nor ping.
func checkDefaultRoute(h *hostNet, probe *probeResult, require bool) module.CheckResult {
	const id = "linux.default-route"
	v := newVerdict()
	gws, defaults, byMetric := defaultGatewaysOf(h.routes4)
	if defaults == 0 {
		if !require {
			return module.CheckResult{ID: id, Status: module.StatusPass, Message: "no IPv4 default route (not required)"}
		}
		v.add(module.StatusWarn, "no IPv4 default route")
		return v.result(id, "", nil)
	}
	metrics := make([]int, 0, len(byMetric))
	for m := range byMetric {
		metrics = append(metrics, m)
	}
	sort.Ints(metrics)
	if byMetric[metrics[0]] > 1 {
		v.add(module.StatusWarn, fmt.Sprintf("%d IPv4 default routes share metric %d, so the kernel picks one arbitrarily (give them different metrics, or use one multipath route)", byMetric[metrics[0]], metrics[0]))
	}
	neigh := h.neigh
	if probe != nil && probe.neigh != nil {
		neigh = probe.neigh
	}
	own := map[netip.Addr]string{}
	for i := range h.links {
		for _, p := range h.links[i].globalAddrs() {
			own[p.Addr()] = h.links[i].Ifname
		}
	}
	var shown []string
	for _, g := range gws {
		who := g.addr.String() + " dev " + g.dev
		shown = append(shown, who)
		l := h.byName[g.dev]
		switch {
		case l == nil:
			v.add(module.StatusFail, fmt.Sprintf("default gateway %s: interface %s does not exist", g.addr, g.dev))
			continue
		case !l.up() || !l.carrier():
			v.add(module.StatusFail, fmt.Sprintf("default route via %s, but %s is down", g.addr, g.dev))
			continue
		}
		if dev, ok := own[g.addr]; ok {
			v.add(module.StatusFail, fmt.Sprintf("default gateway %s is this host's own address (on %s)", g.addr, dev))
			continue
		}
		if !g.onlink && !connected(h, g.addr, g.dev) {
			v.add(module.StatusFail, fmt.Sprintf("default gateway %s is not in any subnet on %s (wrong gateway or netmask?)", g.addr, g.dev))
			continue
		}
		state := neighState(neigh, g.addr.String(), g.dev)
		ping, pinged := -1, false
		if probe != nil {
			ping, pinged = probe.ping[g.addr.String()]
		}
		switch {
		case state == "FAILED" || state == "INCOMPLETE":
			v.add(module.StatusFail, fmt.Sprintf("default gateway %s does not answer ARP on %s (neighbour %s)", g.addr, g.dev, strings.ToLower(state)))
		case pinged && ping == 1 && state == "":
			v.add(module.StatusWarn, fmt.Sprintf("default gateway %s answers neither ping nor ARP", g.addr))
		}
	}
	det := map[string]any{"default_routes": defaults, "gateways": shown}
	return v.result(id, fmt.Sprintf("default via %s", strings.Join(shown, ", ")), det)
}

// connected reports whether a is inside a subnet on dev: an address's
// prefix, or a link-scope route.
func connected(h *hostNet, a netip.Addr, dev string) bool {
	if l := h.byName[dev]; l != nil {
		for _, p := range l.globalAddrs() {
			if p.Bits() < p.Addr().BitLen() && p.Masked().Contains(a) {
				return true
			}
		}
	}
	for _, r := range h.routes4 {
		if r.Dev != dev || r.Gateway != "" || r.Dst == "default" {
			continue
		}
		if p, err := netip.ParsePrefix(r.Dst); err == nil && p.Contains(a) {
			return true
		}
		if b, err := netip.ParseAddr(r.Dst); err == nil && b == a {
			return true
		}
	}
	return false
}

// neighState is the neighbour table state for addr on dev: REACHABLE,
// STALE, FAILED and so on, or "" when there is no entry.
func neighState(rows []neighRow, addr, dev string) string {
	for _, r := range rows {
		if r.Dst == addr && (dev == "" || r.Dev == dev) {
			for _, s := range []string{"FAILED", "INCOMPLETE", "REACHABLE", "PERMANENT", "NOARP", "STALE", "DELAY", "PROBE"} {
				if slices.Contains(r.State, s) {
					return s
				}
			}
			return strings.Join(r.State, ",")
		}
	}
	return ""
}

// --- Addresses ---

// checkAddresses fails when one address is on two interfaces and warns
// when subnets on different interfaces overlap, both within one VRF.
// /32 and /128 addresses (VIPs, loopbacks) never overlap.
func checkAddresses(h *hostNet) module.CheckResult {
	const id = "linux.addresses"
	type owned struct {
		p   netip.Prefix
		dev string
		vrf string
	}
	var all []owned
	for i := range h.links {
		l := &h.links[i]
		if l.LinkType == "loopback" || h.ignored(l.Ifname) {
			continue
		}
		for _, p := range l.globalAddrs() {
			all = append(all, owned{p, l.Ifname, h.vrf(l)})
		}
	}
	if len(all) == 0 {
		return skip(id, "no global addresses")
	}
	v := newVerdict()
	seen := map[string]bool{}
	for i := 0; i < len(all); i++ {
		for j := i + 1; j < len(all); j++ {
			a, b := all[i], all[j]
			if a.dev == b.dev || a.vrf != b.vrf {
				continue
			}
			switch {
			case a.p.Addr() == b.p.Addr():
				v.add(module.StatusFail, fmt.Sprintf("%s is on both %s and %s", a.p.Addr(), a.dev, b.dev))
			case a.p.Bits() < a.p.Addr().BitLen() && b.p.Bits() < b.p.Addr().BitLen() && a.p.Masked().Overlaps(b.p.Masked()):
				k := a.dev + "|" + b.dev + "|" + a.p.Masked().String() + b.p.Masked().String()
				if seen[k] {
					continue
				}
				seen[k] = true
				v.add(module.StatusWarn, fmt.Sprintf("%s on %s overlaps %s on %s (replies can leave by the wrong interface)", a.p, a.dev, b.p, b.dev))
			}
		}
	}
	devs := map[string]bool{}
	for _, a := range all {
		devs[a.dev] = true
	}
	return v.result(id, fmt.Sprintf("%d address(es) on %d interface(s), no duplicates or overlapping subnets", len(all), len(devs)),
		map[string]any{"addresses": len(all), "interfaces": len(devs)})
}

// --- Link state, speed and duplex ---

// checkLinks fails when an interface with addresses (or a bridge port)
// is up but has no carrier, warns when an interface with addresses is
// administratively down, and warns on half duplex or a NIC slower than
// minMbps. Bond members are left to linux.bonds; NICs nothing uses are
// not judged.
func checkLinks(h *hostNet, minMbps int) module.CheckResult {
	const id = "linux.links"
	v := newVerdict()
	judged := 0
	for i := range h.links {
		l := &h.links[i]
		if l.LinkType == "loopback" || h.ignored(l.Ifname) || containerNet(l.Ifname) {
			continue
		}
		k := l.kind()
		if k != "ethernet" && k != "bond" && k != "vlan" && k != "bridge" && k != "macvlan" && k != "infiniband" {
			continue
		}
		addrs := len(l.globalAddrs()) > 0
		mk := h.masterKind(l)
		used := addrs || mk == "bridge" || len(h.children(l.Ifname)) > 0
		if mk == "bond" || !used {
			continue
		}
		judged++
		switch {
		case !l.up() && addrs:
			v.add(module.StatusWarn, fmt.Sprintf("%s has addresses but is administratively down", l.Ifname))
		case !l.up():
		case !l.carrier() && mk == "bridge":
			v.add(module.StatusWarn, fmt.Sprintf("bridge port %s (in %s) has no link", l.Ifname, l.Master))
		case !l.carrier():
			v.add(module.StatusFail, fmt.Sprintf("%s is up but has no link (%s)", l.Ifname, strings.ToLower(l.Operstate)))
		}
		if !l.physical() || !l.carrier() {
			continue
		}
		if d := h.speeds[l.Ifname]["duplex"]; d == "half" {
			v.add(module.StatusWarn, fmt.Sprintf("%s runs half duplex (autonegotiation failed, or forced on one end?)", l.Ifname))
		}
		if s, err := strconv.Atoi(h.speeds[l.Ifname]["speed"]); err == nil && s > 0 && minMbps > 0 && s < minMbps {
			v.add(module.StatusWarn, fmt.Sprintf("%s links at %d Mb/s, below %d Mb/s (cable, port or negotiation?)", l.Ifname, s, minMbps))
		}
	}
	// Bond members feed linux.bonds, but their speed and duplex are only
	// judged here.
	for i := range h.links {
		l := &h.links[i]
		if h.masterKind(l) != "bond" || !l.carrier() || h.ignored(l.Ifname) {
			continue
		}
		if d := h.speeds[l.Ifname]["duplex"]; d == "half" {
			v.add(module.StatusWarn, fmt.Sprintf("bond member %s runs half duplex", l.Ifname))
		}
		if s, err := strconv.Atoi(h.speeds[l.Ifname]["speed"]); err == nil && s > 0 && minMbps > 0 && s < minMbps {
			v.add(module.StatusWarn, fmt.Sprintf("bond member %s links at %d Mb/s, below %d Mb/s", l.Ifname, s, minMbps))
		}
	}
	if judged == 0 && v.status == module.StatusPass {
		return skip(id, "no configured interfaces")
	}
	return v.result(id, fmt.Sprintf("%d configured interface(s) up with link", judged), map[string]any{"interfaces": judged, "min_speed_mbps": minMbps})
}

// --- MTU ---

// checkMTU fails when a VLAN (or other stacked link) or a bridge has a
// larger MTU than the link under it, and warns when bond members or
// bridge ports disagree, or when an interface with addresses differs from
// vars.net_expected_mtu.
func checkMTU(h *hostNet, expected int) module.CheckResult {
	const id = "linux.mtu"
	v := newVerdict()
	mtus := map[int]bool{}
	for i := range h.links {
		l := &h.links[i]
		if l.LinkType == "loopback" || h.ignored(l.Ifname) {
			continue
		}
		mtus[l.MTU] = true
		if p := h.byName[l.Link]; p != nil && l.MTU > p.MTU {
			v.add(module.StatusFail, fmt.Sprintf("%s has MTU %d, above %d on its parent %s", l.Ifname, l.MTU, p.MTU, p.Ifname))
		}
		switch l.kind() {
		case "bond":
			for _, m := range h.members(l.Ifname) {
				if m.MTU != l.MTU {
					v.add(module.StatusWarn, fmt.Sprintf("bond member %s has MTU %d, bond %s has %d", m.Ifname, m.MTU, l.Ifname, l.MTU))
				}
			}
		case "bridge":
			ports := h.members(l.Ifname)
			low := 0
			var lowAt string
			diff := false
			for _, p := range ports {
				if containerNet(p.Ifname) {
					continue // veth and tap ports follow the bridge
				}
				if low != 0 && p.MTU != low {
					diff = true
				}
				if low == 0 || p.MTU < low {
					low, lowAt = p.MTU, p.Ifname
				}
			}
			if low > 0 && l.MTU > low {
				v.add(module.StatusFail, fmt.Sprintf("bridge %s has MTU %d, above %d on its port %s (large frames are dropped)", l.Ifname, l.MTU, low, lowAt))
			} else if diff {
				v.add(module.StatusWarn, fmt.Sprintf("ports of bridge %s have different MTUs", l.Ifname))
			}
		}
		if expected > 0 && len(l.globalAddrs()) > 0 && l.MTU != expected {
			v.add(module.StatusWarn, fmt.Sprintf("%s has MTU %d, expected %d", l.Ifname, l.MTU, expected))
		}
	}
	var list []int
	for m := range mtus {
		list = append(list, m)
	}
	sort.Ints(list)
	det := map[string]any{"mtus": list}
	if expected > 0 {
		det["expected_mtu"] = expected
	}
	return v.result(id, fmt.Sprintf("MTUs consistent (%s)", joinInts(list)), det)
}

func joinInts(v []int) string {
	s := make([]string, len(v))
	for i, n := range v {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, ", ")
}

// --- Error and drop counters ---

type linkCounters struct {
	Ifname   string `json:"ifname"`
	LinkType string `json:"link_type"`
	Stats64  *struct {
		Rx counterSet `json:"rx"`
		Tx counterSet `json:"tx"`
	} `json:"stats64"`
}

type counterSet struct {
	Packets   uint64 `json:"packets"`
	Errors    uint64 `json:"errors"`
	Dropped   uint64 `json:"dropped"`
	CRC       uint64 `json:"crc_errors"`
	Frame     uint64 `json:"frame_errors"`
	Missed    uint64 `json:"missed_errors"`
	Carrier   uint64 `json:"carrier_errors"`
	Collision uint64 `json:"collisions"`
}

// parseCounterSample reads the two JSON documents netCounterSample
// prints. The second is nil when the sample was cut short.
func parseCounterSample(s string) (first, second map[string]linkCounters, err error) {
	dec := json.NewDecoder(bytes.NewReader([]byte(s)))
	read := func() (map[string]linkCounters, error) {
		var ls []linkCounters
		if err := dec.Decode(&ls); err != nil {
			return nil, err
		}
		m := map[string]linkCounters{}
		for _, l := range ls {
			if l.Stats64 != nil {
				m[l.Ifname] = l
			}
		}
		return m, nil
	}
	if first, err = read(); err != nil {
		return nil, nil, fmt.Errorf("parse ip -s link: %w", err)
	}
	second, _ = read()
	return first, second, nil
}

// countersFromAddrs is the fallback when no sample was taken: the totals
// ip -s addr already printed.
func countersFromAddrs(links []ipLink) map[string]linkCounters {
	m := map[string]linkCounters{}
	for _, l := range links {
		if l.Stats64 == nil {
			continue
		}
		c := linkCounters{Ifname: l.Ifname, LinkType: l.LinkType}
		c.Stats64 = &struct {
			Rx counterSet `json:"rx"`
			Tx counterSet `json:"tx"`
		}{
			Rx: counterSet{Packets: l.Stats64.Rx.Packets, Errors: l.Stats64.Rx.Errors, Dropped: l.Stats64.Rx.Dropped},
			Tx: counterSet{Packets: l.Stats64.Tx.Packets, Errors: l.Stats64.Tx.Errors, Dropped: l.Stats64.Tx.Dropped},
		}
		m[l.Ifname] = c
	}
	return m
}

func sub(a, b uint64) uint64 {
	if a < b {
		return 0 // counter reset
	}
	return a - b
}

// checkErrors warns when an interface's errors exceed errPct of its
// packets, or rose during the sample; and, when dropPct is set, when
// drops exceed it. Linux counts frames for protocols nothing listens to
// (LLDP, unknown VLANs) as drops, so drops are not judged by default.
func checkErrors(first, second map[string]linkCounters, ignored func(string) bool, errPct, dropPct float64, window int) module.CheckResult {
	const id = "linux.if-errors"
	if len(first) == 0 {
		return skip(id, "no interface counters")
	}
	v := newVerdict()
	names := make([]string, 0, len(first))
	for n := range first {
		names = append(names, n)
	}
	sort.Strings(names)
	worst, worstAt := 0.0, ""
	for _, n := range names {
		c := first[n]
		if c.LinkType == "loopback" || ignored(n) {
			continue
		}
		rx, tx := c.Stats64.Rx, c.Stats64.Tx
		// Errored frames are not counted as packets.
		errs := rx.Errors + tx.Errors
		pkts := rx.Packets + tx.Packets + errs
		if pkts > 0 {
			pct := float64(errs) / float64(pkts) * 100
			if pct > worst {
				worst, worstAt = pct, n
			}
			if errPct > 0 && pct > errPct {
				msg := fmt.Sprintf("%s: %.2f%% of packets had errors (%d rx, %d tx", n, pct, rx.Errors, tx.Errors)
				if rx.CRC > 0 {
					msg += fmt.Sprintf(", %d CRC", rx.CRC)
				}
				v.add(module.StatusWarn, msg+")")
			}
			if dropPct > 0 {
				if d := float64(rx.Dropped+tx.Dropped) / float64(pkts) * 100; d > dropPct {
					v.add(module.StatusWarn, fmt.Sprintf("%s: %.2f%% of packets dropped (%d rx, %d tx)", n, d, rx.Dropped, tx.Dropped))
				}
			}
		}
		if tx.Collision > 0 {
			v.add(module.StatusWarn, fmt.Sprintf("%s: %d collisions (half duplex somewhere on the link)", n, tx.Collision))
		}
		s, ok := second[n]
		if !ok || s.Stats64 == nil {
			continue
		}
		dErr := sub(s.Stats64.Rx.Errors, rx.Errors) + sub(s.Stats64.Tx.Errors, tx.Errors)
		dCarrier := sub(s.Stats64.Tx.Carrier, tx.Carrier)
		dPkts := sub(s.Stats64.Rx.Packets, rx.Packets) + sub(s.Stats64.Tx.Packets, tx.Packets)
		if dErr > 0 {
			v.add(module.StatusWarn, fmt.Sprintf("%s: errors rising, +%d in %ds", n, dErr, window))
		}
		if dCarrier > 0 {
			v.add(module.StatusWarn, fmt.Sprintf("%s: carrier errors rising, +%d in %ds (link flapping?)", n, dCarrier, window))
		}
		if dropPct > 0 && dPkts > 0 {
			dDrop := sub(s.Stats64.Rx.Dropped, rx.Dropped) + sub(s.Stats64.Tx.Dropped, tx.Dropped)
			if d := float64(dDrop) / float64(dPkts) * 100; d > dropPct {
				v.add(module.StatusWarn, fmt.Sprintf("%s: %.1f%% of packets dropped in the last %ds", n, d, window))
			}
		}
	}
	det := map[string]any{"interfaces": len(names), "worst_error_pct": worst, "error_warn_pct": errPct}
	if worstAt != "" {
		det["worst_interface"] = worstAt
	}
	if second != nil {
		det["sample_seconds"] = window
	}
	if dropPct > 0 {
		det["drop_warn_pct"] = dropPct
	}
	ok := fmt.Sprintf("errors under %g%% of packets on %d interface(s)", errPct, len(names))
	if second != nil {
		ok += fmt.Sprintf(", none rising over %ds", window)
	}
	return v.result(id, ok, det)
}

// --- DNS ---

type resolvConf struct {
	nameservers []string
	search      []string
	domainLine  bool
	searchLine  bool
}

func parseResolvConfRaw(s string) resolvConf {
	var rc resolvConf
	for _, l := range lines(s) {
		f := strings.Fields(l)
		if len(f) < 2 || strings.HasPrefix(f[0], "#") || strings.HasPrefix(f[0], ";") {
			continue
		}
		switch f[0] {
		case "nameserver":
			rc.nameservers = append(rc.nameservers, f[1])
		case "domain":
			rc.domainLine = true
			rc.search = f[1:2] // the last of search or domain wins
		case "search":
			rc.searchLine = true
			rc.search = f[1:]
		}
	}
	return rc
}

// dnsAnswer is one server's probe outcome.
type dnsAnswer struct {
	server string
	rcode  int // -1: no reply
}

func parseDNSProbe(s string) []dnsAnswer {
	var out []dnsAnswer
	for _, l := range lines(s) {
		f := strings.Fields(l)
		a := dnsAnswer{rcode: -1}
		switch len(f) {
		case 1:
			a.server = f[0]
		case 2:
			a.server = f[1]
			if len(f[0]) == 8 && f[0][:4] == dnsProbeID {
				if b, err := strconv.ParseUint(f[0][4:], 16, 16); err == nil && b&0x8000 != 0 {
					a.rcode = int(b & 0xf)
				}
			}
		default:
			continue
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].server < out[j].server })
	return out
}

var rcodeNames = map[int]string{1: "FORMERR", 2: "SERVFAIL", 4: "NOTIMP", 5: "REFUSED"}

// dnsInput is what checkDNS reads.
type dnsInput struct {
	resolv    resolvConf
	resolved  []string // systemd-resolved's upstream servers, when it runs
	stub      bool     // resolv.conf points only at a local stub
	probe     []dnsAnswer
	probed    bool
	testName  string
	testOK    bool
	testError string
}

// checkDNS fails with no resolvers, when every resolver probed is
// unreachable, or when vars.net_dns_test_name does not resolve; warns
// when some resolvers are unreachable or refuse to answer, on more than
// three nameservers, the mDNS-only ".local" as a search domain, duplicate
// or too many search domains, and both domain and search lines.
func checkDNS(in dnsInput) module.CheckResult {
	const id = "linux.dns"
	v := newVerdict()
	rc := in.resolv
	if len(rc.nameservers) == 0 {
		v.add(module.StatusFail, "no nameserver in /etc/resolv.conf (glibc falls back to 127.0.0.1)")
	}
	if in.stub && in.resolved != nil && len(in.resolved) == 0 {
		v.add(module.StatusFail, "resolv.conf points at the systemd-resolved stub, which has no upstream DNS servers")
	}
	if len(rc.nameservers) > resolvConfMaxServers {
		v.add(module.StatusWarn, fmt.Sprintf("%d nameservers in resolv.conf; only the first %d are used (%s ignored)", len(rc.nameservers), resolvConfMaxServers, strings.Join(rc.nameservers[resolvConfMaxServers:], ", ")))
	}
	seen := map[string]bool{}
	for _, d := range rc.search {
		d = strings.ToLower(strings.TrimSuffix(d, "."))
		if d == "local" || strings.HasSuffix(d, ".local") {
			v.add(module.StatusWarn, fmt.Sprintf("search domain %q is under .local, which is reserved for mDNS (RFC 6762); unicast DNS lookups in it are unreliable", d))
		}
		if seen[d] {
			v.add(module.StatusWarn, fmt.Sprintf("search domain %s listed twice", d))
		}
		seen[d] = true
	}
	if len(rc.search) > resolvConfMaxSearch {
		v.add(module.StatusWarn, fmt.Sprintf("%d search domains; glibc before 2.26 uses only %d, and each adds lookups for every short name", len(rc.search), resolvConfMaxSearch))
	}
	if rc.domainLine && rc.searchLine {
		v.add(module.StatusWarn, "resolv.conf has both domain and search lines; only the last one counts")
	}
	if in.probed {
		var down, bad []string
		for _, a := range in.probe {
			switch {
			case a.rcode < 0:
				down = append(down, a.server)
			case rcodeNames[a.rcode] != "":
				bad = append(bad, a.server+" "+rcodeNames[a.rcode])
			}
		}
		switch {
		case len(in.probe) > 0 && len(down) == len(in.probe):
			v.add(module.StatusFail, "no DNS server answers: "+strings.Join(down, ", "))
		case len(down) > 0:
			v.add(module.StatusWarn, "DNS server not answering: "+strings.Join(down, ", "))
		}
		if len(bad) > 0 {
			v.add(module.StatusWarn, "DNS server refuses or fails queries: "+strings.Join(bad, ", "))
		}
	}
	if in.testName != "" && !in.testOK {
		msg := "cannot resolve " + in.testName
		if in.testError != "" {
			msg += " (" + in.testError + ")"
		}
		v.add(module.StatusFail, msg)
	}
	det := map[string]any{"nameservers": rc.nameservers, "search": rc.search}
	if in.resolved != nil {
		det["resolved_servers"] = in.resolved
	}
	if in.probed {
		answered := 0
		for _, a := range in.probe {
			if a.rcode >= 0 {
				answered++
			}
		}
		det["answering"] = answered
	}
	ok := fmt.Sprintf("%d nameserver(s)", len(rc.nameservers))
	if in.probed && len(in.probe) > 0 {
		ok += ", all answering"
	}
	if in.testName != "" {
		ok += ", " + in.testName + " resolves"
	}
	return v.result(id, ok, det)
}

// resolvedServers lists systemd-resolved's upstream servers from the
// parsed resolvectl output.
func resolvedServers(m map[string]any) []string {
	out := []string{}
	if g, ok := m["global"].([]string); ok {
		out = append(out, g...)
	}
	if links, ok := m["links"].(map[string]any); ok {
		keys := make([]string, 0, len(links))
		for k := range links {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if s, ok := links[k].([]string); ok {
				for _, x := range s {
					if !slices.Contains(out, x) {
						out = append(out, x)
					}
				}
			}
		}
	}
	return out
}

// probeable keeps the servers bash can reach over /dev/udp: IP addresses,
// without port suffixes or DoT names.
func probeable(servers []string) []string {
	var out []string
	for _, s := range servers {
		s, _, _ = strings.Cut(s, "#")
		if a, err := netip.ParseAddr(s); err == nil && !slices.Contains(out, a.String()) && a.Zone() == "" {
			out = append(out, a.String())
		}
	}
	return out
}

// --- Hostname ---

// checkHostname warns when the FQDN does not resolve or resolves only to
// loopback, and fails when it resolves to an address this host does not
// have.
func checkHostname(h *hostNet, out string) module.CheckResult {
	const id = "linux.hostname"
	ls := lines(out)
	if len(ls) == 0 {
		return skip(id, "cannot read the hostname")
	}
	fqdn := strings.TrimSpace(ls[0])
	own := map[netip.Addr]bool{}
	for i := range h.links {
		for _, a := range h.links[i].AddrInfo {
			if x, err := netip.ParseAddr(a.Local); err == nil {
				own[x] = true
			}
		}
	}
	var mine, loop, foreign []string
	seen := map[netip.Addr]bool{}
	for _, l := range ls[1:] {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		a, err := netip.ParseAddr(f[0])
		if err != nil || seen[a.WithZone("")] {
			continue
		}
		a = a.WithZone("")
		seen[a] = true
		switch {
		case a.IsLoopback():
			loop = append(loop, a.String())
		case a.IsLinkLocalUnicast():
		case own[a]:
			mine = append(mine, a.String())
		default:
			foreign = append(foreign, a.String())
		}
	}
	v := newVerdict()
	switch {
	case len(foreign) > 0:
		v.add(module.StatusFail, fmt.Sprintf("%s resolves to %s, not an address of this host (stale DNS or /etc/hosts?)", fqdn, strings.Join(foreign, ", ")))
	case len(mine) == 0 && len(loop) > 0:
		v.add(module.StatusWarn, fmt.Sprintf("%s resolves only to %s; cluster and RPC software will advertise loopback (fix /etc/hosts or DNS)", fqdn, strings.Join(loop, ", ")))
	case len(mine) == 0:
		v.add(module.StatusWarn, fmt.Sprintf("%s does not resolve", fqdn))
	}
	det := map[string]any{"fqdn": fqdn, "resolves_to": append(append(append([]string{}, mine...), loop...), foreign...)}
	return v.result(id, fmt.Sprintf("%s resolves to %s", fqdn, strings.Join(mine, ", ")), det)
}

// --- Forwarding and reverse path filtering ---

// parseNetSysctl reads grep -H output into path-relative keys:
// "ipv4/ip_forward", "ipv4/conf/eth0/rp_filter".
func parseNetSysctl(s string) map[string]int {
	out := map[string]int{}
	for _, l := range lines(s) {
		p, val, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			continue
		}
		out[strings.TrimPrefix(p, "/proc/sys/net/")] = n
	}
	return out
}

// customRules counts policy routing rules beyond the kernel's three
// (local, main, default).
func customRules(s string) int {
	var rules []struct {
		Table string `json:"table"`
		Src   string `json:"src"`
	}
	if json.Unmarshal([]byte(s), &rules) != nil {
		return 0
	}
	n := 0
	for _, r := range rules {
		if r.Src == "all" && (r.Table == "local" || r.Table == "main" || r.Table == "default") {
			continue
		}
		n++
	}
	return n
}

// checkRPFilter warns when a host has addresses in different subnets on
// several interfaces, runs strict reverse path filtering (rp_filter 1) on
// one of them, and has no policy routing: a reply or a packet arriving on
// the interface the routing table would not use is dropped silently.
func checkRPFilter(h *hostNet, sysctl map[string]int, rules int) module.CheckResult {
	const id = "linux.rp-filter"
	if len(sysctl) == 0 {
		return skip(id, "cannot read rp_filter")
	}
	all := sysctl["ipv4/conf/all/rp_filter"]
	var homes []string
	nets := map[netip.Prefix]bool{}
	strict := []string{}
	for i := range h.links {
		l := &h.links[i]
		if l.LinkType == "loopback" || containerNet(l.Ifname) || h.ignored(l.Ifname) || h.vrf(l) != "" || !l.carrier() {
			continue
		}
		var v4 []netip.Prefix
		for _, p := range l.globalAddrs() {
			if p.Addr().Is4() && p.Bits() < 32 {
				v4 = append(v4, p.Masked())
			}
		}
		if len(v4) == 0 {
			continue
		}
		homes = append(homes, l.Ifname)
		for _, p := range v4 {
			nets[p] = true
		}
		if max(all, sysctl["ipv4/conf/"+l.Ifname+"/rp_filter"]) == 1 {
			strict = append(strict, l.Ifname)
		}
	}
	det := map[string]any{"all": all, "interfaces": homes, "strict": strict, "policy_rules": rules}
	r := module.CheckResult{ID: id, Status: module.StatusPass, Details: det}
	switch {
	case len(homes) < 2 || len(nets) < 2:
		r.Message = "single-homed, reverse path filtering cannot drop replies"
	case len(strict) == 0:
		r.Message = fmt.Sprintf("multi-homed (%s), rp_filter loose or off", strings.Join(homes, ", "))
	case rules > 0:
		r.Message = fmt.Sprintf("multi-homed with strict rp_filter on %s and %d policy routing rule(s)", strings.Join(strict, ", "), rules)
	default:
		r.Status = module.StatusWarn
		r.Message = fmt.Sprintf("multi-homed (%s) with strict rp_filter on %s and no policy routing: traffic arriving on an interface the routes would not use is dropped (set rp_filter 2, or add source-based rules)",
			strings.Join(homes, ", "), strings.Join(strict, ", "))
	}
	return r
}

// checkForwarding reports IP forwarding. With vars.net_expect_forwarding
// set it warns when the setting differs; otherwise it warns when
// forwarding is on and nothing on the host explains it (a routing
// daemon, container or VM networks, WireGuard).
func checkForwarding(h *hostNet, sysctl map[string]int, units map[string]bool, expect *bool) module.CheckResult {
	const id = "linux.ip-forwarding"
	v4, ok4 := sysctl["ipv4/ip_forward"]
	v6 := sysctl["ipv6/conf/all/forwarding"]
	if !ok4 {
		return skip(id, "cannot read ip_forward")
	}
	on := v4 == 1 || v6 == 1
	var fams []string
	if v4 == 1 {
		fams = append(fams, "IPv4")
	}
	if v6 == 1 {
		fams = append(fams, "IPv6")
	}
	var why []string
	for _, u := range []string{"frr", "bird"} {
		if units[u] {
			why = append(why, u)
		}
	}
	for i := range h.links {
		l := &h.links[i]
		k := l.kind()
		if (containerNet(l.Ifname) && k != "veth" && k != "tun" && k != "tap") || k == "wireguard" {
			why = append(why, l.Ifname)
		}
	}
	det := map[string]any{"ipv4": v4 == 1, "ipv6": v6 == 1}
	if len(why) > 0 {
		det["explained_by"] = why
	}
	r := module.CheckResult{ID: id, Status: module.StatusPass, Details: det}
	switch {
	case expect != nil && *expect && !on:
		r.Status, r.Message = module.StatusWarn, "IP forwarding is off, but this host is expected to route"
	case expect != nil && !*expect && on:
		r.Status, r.Message = module.StatusWarn, strings.Join(fams, " and ")+" forwarding is on, but this host is not expected to route"
	case expect != nil || !on:
		r.Message = "IP forwarding " + map[bool]string{true: "on (" + strings.Join(fams, ", ") + ")", false: "off"}[on]
	case len(why) > 0:
		r.Message = fmt.Sprintf("%s forwarding on, expected with %s", strings.Join(fams, " and "), strings.Join(why, ", "))
	default:
		r.Status = module.StatusWarn
		r.Message = strings.Join(fams, " and ") + " forwarding is on, and no routing daemon, container or VM network explains it (set vars.net_expect_forwarding if intended)"
	}
	return r
}

// --- NetworkManager drift ---

// splitNMCLI splits one nmcli -t line on unescaped colons.
func splitNMCLI(l string) []string {
	var out []string
	var cur strings.Builder
	for i := 0; i < len(l); i++ {
		switch {
		case l[i] == '\\' && i+1 < len(l):
			i++
			cur.WriteByte(l[i])
		case l[i] == ':':
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(l[i])
		}
	}
	return append(out, cur.String())
}

// checkNMDrift warns when NetworkManager runs but an Ethernet, bond,
// VLAN or bridge interface was configured outside it (state "connected
// (externally)": lost when NetworkManager restarts or the host reboots),
// or a device is stuck connecting.
func checkNMDrift(h *hostNet, out string) module.CheckResult {
	const id = "linux.nm-drift"
	v := newVerdict()
	n := 0
	var unmanaged []string
	for _, l := range lines(out) {
		f := splitNMCLI(l)
		if len(f) < 4 {
			continue
		}
		dev, typ, state := f[0], f[1], f[2]
		if containerNet(dev) || h.ignored(dev) {
			continue
		}
		switch typ {
		case "ethernet", "bond", "vlan", "bridge", "team", "infiniband", "macvlan":
		default:
			continue
		}
		n++
		switch {
		case strings.Contains(state, "externally"):
			v.add(module.StatusWarn, fmt.Sprintf("%s (%s) is configured outside NetworkManager; the change is lost on reboot or NetworkManager restart", dev, typ))
		case strings.HasPrefix(state, "connecting") || strings.HasPrefix(state, "deactivating"):
			v.add(module.StatusWarn, fmt.Sprintf("%s is stuck %s", dev, state))
		case state == "unmanaged":
			if l := h.byName[dev]; l != nil && len(l.globalAddrs()) > 0 {
				unmanaged = append(unmanaged, dev)
			}
		}
	}
	if n == 0 && v.status == module.StatusPass {
		return skip(id, "NetworkManager manages no Ethernet, bond, VLAN or bridge devices")
	}
	det := map[string]any{"devices": n}
	ok := fmt.Sprintf("%d device(s) match their NetworkManager profiles", n)
	if len(unmanaged) > 0 {
		det["unmanaged_with_addresses"] = unmanaged
		ok += "; unmanaged by choice: " + strings.Join(unmanaged, ", ")
	}
	return v.result(id, ok, det)
}

// --- Vars ---

func intVar(vars map[string]any, key string, def int) int {
	switch v := vars[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case uint64:
		return int(v)
	case float64:
		return int(v)
	case string:
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func boolVarDefault(vars map[string]any, key string, def bool) bool {
	if v, ok := vars[key].(bool); ok {
		return v
	}
	return def
}

// optBool is nil when key is not set.
func optBool(vars map[string]any, key string) *bool {
	if v, ok := vars[key].(bool); ok {
		return &v
	}
	return nil
}

func stringsVar(vars map[string]any, key string) []string {
	switch v := vars[key].(type) {
	case []string:
		return v
	case []any:
		var out []string
		for _, x := range v {
			out = append(out, fmt.Sprint(x))
		}
		return out
	case string:
		return strings.Fields(strings.ReplaceAll(v, ",", " "))
	}
	return nil
}

package netfs

import (
	"fmt"
	"net/netip"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/netfs"
	"github.com/jeubanks/navigator/pkg/topology"
)

// Cross-target check IDs.
const (
	CheckExportMatch  = "netfs.export-match"
	CheckShareMatch   = "netfs.share-match"
	CheckVersionMatch = "netfs.version-match"
	CheckIdmapMatch   = "netfs.idmap-match"
	CheckClock        = "netfs.clock"
	CheckPathMTU      = "netfs.path-mtu"
	CheckServerLoad   = "netfs.server-load"
)

// pair is a mount on a client matched with its server.
type pair struct {
	client, server side
	mount          joinMount
}

// side is one target in the join.
type side struct {
	target inventory.Target
	data   *joinData
}

func (s side) name() string { return s.target.Name }

// owns reports whether addr (a name or address) is this host.
func (s side) owns(addr string) bool {
	if addr == "" {
		return false
	}
	if strings.EqualFold(addr, s.target.Name) || strings.EqualFold(addr, s.target.Address) || strings.EqualFold(addr, s.data.FQDN) {
		return true
	}
	for _, a := range s.data.Addresses {
		if a == addr {
			return true
		}
	}
	return false
}

// addrs are every address the host may come from.
func (s side) addrs() []netip.Addr {
	var out []netip.Addr
	for _, a := range append([]string{s.target.Address}, s.data.Addresses...) {
		if ip, err := netip.ParseAddr(a); err == nil {
			out = append(out, ip)
		}
	}
	return out
}

func loopback(addr string) bool {
	ip, err := netip.ParseAddr(addr)
	return err == nil && ip.IsLoopback() || strings.EqualFold(addr, "localhost")
}

// Join implements module.Joiner: it matches each NFS and SMB mount on one
// target with the server target it comes from.
func (*Module) Join(in module.JoinInput) []module.CheckResult {
	var sides []side
	for _, tc := range in.Targets {
		if tc.Module != "netfs" {
			continue
		}
		if d, ok := joinOf(tc.Checks); ok {
			sides = append(sides, side{target: tc.Target, data: d})
		}
	}
	var pairs []pair
	for _, c := range sides {
		for _, m := range c.data.Mounts {
			for _, s := range sides {
				same := s.name() == c.name()
				if same && (loopback(m.ServerAddr) || loopback(m.Server)) || s.owns(m.ServerAddr) || s.owns(m.Server) {
					pairs = append(pairs, pair{c, s, m})
					break
				}
			}
		}
	}
	trends := latencyTrend(sides, in.Previous, in.PreviousAt)
	if len(pairs) == 0 {
		return trends
	}
	byClient := map[string][]pair{}
	for _, p := range pairs {
		byClient[p.client.name()] = append(byClient[p.client.name()], p)
	}
	var out []module.CheckResult
	clients := make([]string, 0, len(byClient))
	for c := range byClient {
		clients = append(clients, c)
	}
	sort.Strings(clients)
	for _, c := range clients {
		ps := byClient[c]
		exp, share, ver, idm, clk, mtu := newVerdict(), newVerdict(), newVerdict(), newVerdict(), newVerdict(), newVerdict()
		var nfsN, smbN, krbN int
		for _, p := range ps {
			where := fmt.Sprintf("%s on %s from %s", p.mount.MountPoint, c, p.server.name())
			if netfs.IsNFS(p.mount.Type) {
				nfsN++
				matchExport(exp, where, p.client, p.server, p.mount)
				nfsVersion(ver, where, p.server, p.mount)
				if strings.HasPrefix(p.mount.Sec, "krb5") {
					krbN++
					a, b := p.client.data.Domain, p.server.data.Domain
					if a != "" && b != "" && !strings.EqualFold(a, b) {
						idm.add(module.StatusWarn, "%s: client ID-mapping domain %s, server %s: users map to nobody", where, a, b)
					}
				}
			} else {
				smbN++
				matchShare(share, where, p.server, p.mount)
			}
			if a, b := p.client.data.Clock, p.server.data.Clock; a > 0 && b > 0 && p.client.name() != p.server.name() {
				d := a - b
				if d < 0 {
					d = -d
				}
				switch {
				case d > 300:
					clk.add(module.StatusFail, "%s: clocks differ by %ds; Kerberos fails beyond 5 minutes and file times look wrong", where, d)
				case d > 60:
					clk.add(module.StatusWarn, "%s: clocks differ by %ds", where, d)
				}
			}
			pathMTU(mtu, where, in.Map, p.client, p.server)
		}
		dedupe(exp)
		dedupe(ver)
		dedupe(clk)
		dedupe(mtu)
		add := func(id string, v *verdict, ok string, n int) {
			if n == 0 {
				return
			}
			r := v.result(id, ok)
			r.Target, r.Module = c, "netfs"
			out = append(out, r)
		}
		add(CheckExportMatch, exp, "every NFS mount matches an export that allows this client", nfsN)
		add(CheckShareMatch, share, "every SMB mount matches a share on its server", smbN)
		add(CheckVersionMatch, ver, "NFS mounts use the newest version both ends support", nfsN)
		add(CheckIdmapMatch, idm, "Kerberos NFS mounts share the server's ID-mapping domain", krbN)
		add(CheckClock, clk, "clocks agree with the file servers", len(ps))
		if in.Map != nil {
			add(CheckPathMTU, mtu, "the path to each file server carries the endpoints' MTU", len(ps))
		}
	}
	out = append(out, serverLoad(pairs)...)
	return append(out, trends...)
}

// CheckLatencyTrend compares each mount's round trips with the latest saved
// check run.
const CheckLatencyTrend = "netfs.latency-trend"

// latencyTrend warns when an operation's average round trip on a mount
// has risen past nfs_rtt_trend_factor (2) times what the saved run saw,
// and by more than nfs_rtt_trend_floor_ms (5), so noise on fast mounts
// stays quiet.
func latencyTrend(sides []side, prev []module.TargetChecks, at time.Time) []module.CheckResult {
	if len(prev) == 0 {
		return nil
	}
	before := map[string]map[string]joinMount{}
	for _, tc := range prev {
		d, ok := joinOf(tc.Checks)
		if !ok {
			continue
		}
		before[tc.Target.Name] = map[string]joinMount{}
		for _, m := range d.Mounts {
			before[tc.Target.Name][m.Namespace+":"+m.MountPoint] = m
		}
	}
	var out []module.CheckResult
	for _, s := range sides {
		old, ok := before[s.name()]
		if !ok {
			continue
		}
		factor := floatVar(s.target.Vars, "nfs_rtt_trend_factor", 2)
		floor := floatVar(s.target.Vars, "nfs_rtt_trend_floor_ms", 5)
		v := newVerdict()
		compared := 0
		for _, m := range s.data.Mounts {
			o, ok := old[m.Namespace+":"+m.MountPoint]
			if !ok {
				continue
			}
			for _, op := range latencyOps {
				now, had := m.RTT[op], o.RTT[op]
				if now == 0 || had == 0 {
					continue
				}
				compared++
				if now > factor*had && now-had > floor {
					label := m.MountPoint
					if m.Namespace != "" {
						label += " (in " + m.Namespace + ")"
					}
					v.add(module.StatusWarn, "%s %s round trips rose from %.1f ms to %.1f ms since the run saved %s", label, op, had, now, at.Local().Format("2006-01-02 15:04"))
				}
			}
		}
		if compared == 0 {
			continue
		}
		r := v.result(CheckLatencyTrend, fmt.Sprintf("NFS round trips are in line with the run saved %s", at.Local().Format("2006-01-02 15:04")))
		r.Target, r.Module = s.name(), "netfs"
		out = append(out, r)
	}
	return out
}

// exportFor finds the export a mount's remote path comes from: the export
// itself or one above it.
func exportFor(exports []netfs.Export, remote string) []netfs.Export {
	best := ""
	for _, e := range exports {
		if (remote == e.Path || strings.HasPrefix(remote, strings.TrimSuffix(e.Path, "/")+"/")) && len(e.Path) > len(best) {
			best = e.Path
		}
	}
	var out []netfs.Export
	for _, e := range exports {
		if e.Path == best {
			out = append(out, e)
		}
	}
	return out
}

// exportsBelow are the exports under dir, which NFSv4 reaches through the
// pseudo file system above them.
func exportsBelow(exports []netfs.Export, dir string) []netfs.Export {
	var out []netfs.Export
	for _, e := range exports {
		if dir == "/" || strings.HasPrefix(e.Path, strings.TrimSuffix(dir, "/")+"/") {
			out = append(out, e)
		}
	}
	return out
}

// allows reports whether an export entry admits a client with these
// addresses and names; ok is false for netgroups nav cannot resolve.
func allows(e netfs.Export, addrs []netip.Addr, names []string) (yes, ok bool) {
	if e.World() {
		return true, true
	}
	if strings.HasPrefix(e.Client, "@") {
		return false, false
	}
	if p, isNet := e.Prefix(); isNet {
		for _, a := range addrs {
			if p.Contains(a.Unmap()) {
				return true, true
			}
		}
		return false, true
	}
	for _, n := range names {
		if n == "" {
			continue
		}
		if m, _ := path.Match(strings.ToLower(e.Client), strings.ToLower(n)); m {
			return true, true
		}
	}
	return false, true
}

func matchExport(v *verdict, where string, client, server side, m joinMount) {
	if len(server.data.Exports) == 0 {
		v.add(module.StatusWarn, "%s: %s exports nothing nav could read", where, server.name())
		return
	}
	pseudo := false
	remote, v4 := m.Remote, m.Type == "nfs4" || strings.HasPrefix(m.Version, "4")
	if root := netfs.PseudoRoot(server.data.Exports); v4 && root != "" {
		// NFSv4 paths are relative to the fsid=0 export.
		remote = path.Join(root, m.Remote)
	}
	cands := exportFor(server.data.Exports, remote)
	if len(cands) == 0 && remote != m.Remote {
		// A server path given in full: judge it as it is.
		remote = m.Remote
		cands = exportFor(server.data.Exports, remote)
	}
	if len(cands) == 0 && v4 {
		// Above every export is the server's NFSv4 pseudo file system,
		// which a client may mount to reach the exports under it.
		if below := exportsBelow(server.data.Exports, remote); len(below) > 0 {
			cands, pseudo = below, true
		}
	}
	if len(cands) == 0 {
		v.add(module.StatusFail, "%s: %s does not export %s (any longer): the next mount fails, and the current one may be stale", where, server.name(), m.Remote)
		return
	}
	// clientaddr= is the address the client uses for this mount; any
	// other address (a container bridge, say) proves nothing.
	addrs := client.addrs()
	if ip, err := netip.ParseAddr(m.ClientAddr); err == nil && !ip.IsUnspecified() {
		addrs = []netip.Addr{ip}
	}
	names := []string{client.target.Name, client.data.FQDN}
	var hit *netfs.Export
	unknown := false
	for i := range cands {
		yes, ok := allows(cands[i], addrs, names)
		if !ok {
			unknown = true
		}
		if yes {
			hit = &cands[i]
			break
		}
	}
	switch {
	case hit == nil && unknown:
		return // a netgroup nav cannot expand may allow it
	case hit == nil && pseudo:
		v.add(module.StatusFail, "%s: no export under %s lists this client's addresses: a remount would be refused", where, remote)
		return
	case hit == nil:
		v.add(module.StatusFail, "%s: export %s does not list this client's addresses: a remount would be refused", where, cands[0].Path)
		return
	case pseudo:
		return // the pseudo file system is read-only and has no sec of its own
	}
	if !m.ReadOnly && hit.Has("ro") {
		v.add(module.StatusWarn, "%s is mounted read-write but %s exports %s read-only to it: writes fail", where, server.name(), hit.Path)
	}
	if sec := hit.Options["sec"]; sec != "" && m.Sec != "" && !secAllows(sec, m.Sec) {
		v.add(module.StatusFail, "%s uses sec=%s but the export allows sec=%s", where, m.Sec, sec)
	}
}

func secAllows(list, sec string) bool {
	for _, s := range strings.Split(list, ":") {
		if s == sec {
			return true
		}
	}
	return false
}

func nfsVersion(v *verdict, where string, server side, m joinMount) {
	vs := server.data.Versions
	if vs == nil || m.Version == "" {
		return
	}
	best := ""
	for _, c := range []string{"4.2", "4.1", "4.0", "3"} {
		if vs[c] || c == "4.0" && vs["4"] {
			best = c
			break
		}
	}
	mv := m.Version
	if mv == "4" {
		mv = "4.0"
	}
	if best != "" && mv < best {
		v.add(module.StatusWarn, "%s uses NFS %s but the server offers %s", where, m.Version, best)
	}
}

func matchShare(v *verdict, where string, server side, m joinMount) {
	if server.data.Shares == nil {
		v.add(module.StatusWarn, "%s: no Samba configuration read on %s (another SMB server?)", where, server.name())
		return
	}
	// //server/share/sub/dir mounts a directory inside the share.
	name, _, _ := strings.Cut(strings.Trim(m.Remote, "/"), "/")
	sh, ok := server.data.Shares[strings.ToLower(name)]
	if !ok {
		v.add(module.StatusFail, "%s: %s has no share [%s]", where, server.name(), name)
		return
	}
	if sh.ReadOnly && !m.ReadOnly {
		v.add(module.StatusWarn, "%s is mounted read-write but [%s] is read only on %s", where, name, server.name())
	}
}

// pathMTU follows the saved map from client to server and reports a hop
// whose MTU is below what the endpoints send.
func pathMTU(v *verdict, where string, snap *topology.Snapshot, client, server side) {
	if snap == nil || client.name() == server.name() {
		return
	}
	devOf := func(name string) string {
		for _, d := range snap.Devices {
			for _, t := range d.Targets {
				if t == name {
					return d.ID
				}
			}
		}
		return ""
	}
	a, b := devOf(client.name()), devOf(server.name())
	if a == "" || b == "" {
		return
	}
	mtuOf := map[string]map[string]int{}
	for _, d := range snap.Devices {
		mtuOf[d.ID] = map[string]int{}
		for _, i := range d.Interfaces {
			mtuOf[d.ID][i.Name] = i.MTU
		}
	}
	type hop struct {
		dev  string
		via  int // index into snap.Links, -1 at the start
		prev int // index into the path
	}
	adj := map[string][]int{}
	for i, l := range snap.Links {
		if l.A.Device != "" && l.B.Device != "" {
			adj[l.A.Device] = append(adj[l.A.Device], i)
			adj[l.B.Device] = append(adj[l.B.Device], i)
		}
	}
	seen := map[string]bool{a: true}
	queue := []hop{{dev: a, via: -1, prev: -1}}
	found := -1
	for i := 0; i < len(queue) && found < 0; i++ {
		for _, li := range adj[queue[i].dev] {
			l := snap.Links[li]
			next := l.B.Device
			if next == queue[i].dev {
				next = l.A.Device
			}
			if seen[next] {
				continue
			}
			seen[next] = true
			queue = append(queue, hop{dev: next, via: li, prev: i})
			if next == b {
				found = len(queue) - 1
				break
			}
		}
	}
	if found < 0 {
		return
	}
	minMTU, minAt := 0, ""
	var ends []int
	for i := found; queue[i].via >= 0; i = queue[i].prev {
		l := snap.Links[queue[i].via]
		for _, e := range []topology.Endpoint{l.A, l.B} {
			mtu := mtuOf[e.Device][e.Interface]
			if mtu == 0 {
				continue
			}
			if e.Device == a || e.Device == b {
				ends = append(ends, mtu)
			}
			if minMTU == 0 || mtu < minMTU {
				minMTU, minAt = mtu, e.Device+" "+e.Interface
			}
		}
	}
	for _, e := range ends {
		if e > minMTU {
			v.add(module.StatusWarn, "%s: an endpoint sends MTU %d but %s on the path has %d; large NFS or SMB reads stall unless path MTU discovery works", where, e, minAt, minMTU)
			return
		}
	}
}

// serverLoad points at a server, not the network, when several clients are
// slow to it and it is short of threads.
func serverLoad(pairs []pair) []module.CheckResult {
	slow := map[string]map[string]bool{}
	starved := map[string]bool{}
	for _, p := range pairs {
		if p.mount.Slow {
			if slow[p.server.name()] == nil {
				slow[p.server.name()] = map[string]bool{}
			}
			slow[p.server.name()][p.client.name()] = true
		}
		starved[p.server.name()] = p.server.data.Starved
	}
	var out []module.CheckResult
	for _, s := range sortedKeys(slow) {
		if len(slow[s]) < 2 {
			continue
		}
		cl := sortedKeys(slow[s])
		r := module.CheckResult{ID: CheckServerLoad, Module: "netfs", Target: s, Status: module.StatusWarn,
			Message: fmt.Sprintf("%d clients are slow to %s (%s)", len(cl), s, strings.Join(cl, ", "))}
		if starved[s] {
			r.Message += " and its nfsd threads are saturated: the server, not the network, is the bottleneck"
		}
		out = append(out, r)
	}
	return out
}

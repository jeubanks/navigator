package netfs

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/netfs"
)

// NFS server and identity commands. Exported so fixtures can be keyed on
// them. Export paths are local directories on the server; nav still never
// names one that sits under a network mount (a re-export).
const (
	CmdExportsConf = "cat /etc/exports /etc/exports.d/*.exports 2>/dev/null; true"
	CmdEtab        = "cat /var/lib/nfs/etab 2>/dev/null; true"
	CmdServerUnits = "systemctl show -p Id -p LoadState -p ActiveState -p UnitFileState nfs-server.service nfs-mountd.service rpcbind.service rpcbind.socket gssproxy.service firewalld.service ufw.service 2>/dev/null; true"
	CmdNfsdStats   = "cat /proc/net/rpc/nfsd"
	CmdVersions    = "cat /proc/fs/nfsd/versions"
	CmdFirewalld   = "firewall-cmd --list-all-zones"
	CmdUFW         = "ufw status"
	CmdSELinux     = "getenforce 2>/dev/null; getsebool nfs_export_all_rw nfs_export_all_ro 2>/dev/null; true"
	CmdIdentity    = `grep -iE '^[[:space:]]*Domain[[:space:]]*=' /etc/idmapd.conf 2>/dev/null; echo "dnsdomain=$(hostname -d 2>/dev/null)"; timedatectl show -p NTPSynchronized 2>/dev/null; [ -e /etc/krb5.keytab ] && echo keytab=yes; true`
	poolMarker     = "%%nav-pool%%"
)

// CmdPoolSample reads the nfsd thread pool counters twice, secs apart.
func CmdPoolSample(secs int) string {
	if secs <= 0 {
		return "cat /proc/fs/nfsd/pool_stats"
	}
	return fmt.Sprintf("cat /proc/fs/nfsd/pool_stats; sleep %d; echo '%s'; cat /proc/fs/nfsd/pool_stats", secs, poolMarker)
}

// Bounds for commands that resolve local paths nav chose by text: an
// export, share or credentials path that is a symlink into a network
// mount passes the text check, and a hung hard mount behind it would
// hold the whole gather.
const (
	pathTimeoutS = 10
	adsTimeoutS  = 30
)

// timeoutVar sets $t to coreutils timeout, ending a command after secs
// and killing it 2 s later, when the host has timeout; else $t is empty
// and commands run unbounded, as before.
func timeoutVar(secs int) string {
	return fmt.Sprintf(`t=; command -v timeout >/dev/null 2>&1 && t="timeout -k 2 %d"; `, secs)
}

// bounded runs one command under timeoutVar. sh -c keeps it a single
// command, which sudo needs.
func bounded(secs int, cmd string) string {
	return "sh -c " + shellQuote(timeoutVar(secs)+"exec $t "+cmd)
}

// timedOut reports timeout's exit codes: 124 timed out, 137 killed.
func timedOut(code int) bool { return code == 124 || code == 137 }

// CmdExportPaths reports, for each local export path, whether it is a
// directory and its SELinux label; "timeout" when the path did not
// answer in time.
func CmdExportPaths(paths []string) string {
	q := make([]string, len(paths))
	for i, p := range paths {
		q[i] = shellQuote(p)
	}
	return timeoutVar(pathTimeoutS) + `for p in ` + strings.Join(q, " ") + `; do $t test -d "$p"; r=$?; if [ $r -eq 0 ]; then echo "dir $($t ls -Zd "$p" 2>/dev/null | awk '{print $1}') $p"; elif [ $r -ge 124 ]; then echo "timeout - $p"; else echo "missing - $p"; fi; done`
}

// CmdExportDf is df for the local export paths.
func CmdExportDf(paths []string) string {
	q := make([]string, len(paths))
	for i, p := range paths {
		q[i] = shellQuote(p)
	}
	return timeoutVar(pathTimeoutS) + "$t df -P -B1 -l " + strings.Join(q, " ")
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// server is what was read about the NFS server side.
type server struct {
	present    bool
	configured []netfs.Export // /etc/exports and exports.d
	served     []netfs.Export // /var/lib/nfs/etab
	units      map[string]unit
	threads    int
	pool       *netfs.Pool // difference over the sample, or since boot
	poolSecs   int
	versions   map[string]bool
	firewall   string              // firewalld, ufw or ""
	zones      map[string]fwZone   // firewalld
	ufwAllows  bool                // ufw allows 2049
	ufwStatus  string              // ufw status output, for other ports
	selinux    string              // Enforcing, Permissive, Disabled
	booleans   map[string]bool     // nfs_export_all_rw/ro
	paths      map[string]pathInfo // export path -> state
	space      map[string]dfUse    // export path -> use
	identity   identity
	samba      *samba
	notRead    map[string]string
	networkFSs []string // network mount points, never touched
}

type fwZone struct {
	active     bool
	accept     bool // target: ACCEPT (the trusted zone)
	services   []string
	ports      []string
	interfaces []string
	sources    []string
}

// containerOnly reports whether the zone only holds container or VM
// bridges, which NFS clients do not come through.
func (z fwZone) containerOnly() bool {
	if len(z.sources) > 0 || len(z.interfaces) == 0 {
		return false
	}
	for _, i := range z.interfaces {
		bridge := false
		for _, p := range []string{"docker", "br-", "podman", "cni", "veth", "virbr", "flannel", "cali", "cilium", "kube"} {
			if strings.HasPrefix(i, p) {
				bridge = true
			}
		}
		if !bridge {
			return false
		}
	}
	return true
}

type pathInfo struct {
	exists bool
	label  string
}

type dfUse struct {
	mount   string
	usedPct float64
}

type identity struct {
	idmapDomain string
	dnsDomain   string
	ntpSynced   string
	keytab      bool
}

// gatherServer reads the server side. It runs alongside the client sample.
func gatherServer(ctx context.Context, x exec, sampleSecs int, network []string) *server {
	s := &server{units: map[string]unit{}, notRead: map[string]string{}, paths: map[string]pathInfo{}, space: map[string]dfUse{}, networkFSs: network}
	if out, err := x.out(ctx, CmdServerUnits); err == nil {
		s.units = parseUnits(out)
	}
	if out, err := x.out(ctx, CmdExportsConf); err == nil {
		s.configured = netfs.ParseExports(out)
	}
	if out, err := x.out(ctx, CmdEtab); err == nil {
		s.served = netfs.ParseEtab(out)
	}
	if out, err := x.out(ctx, CmdIdentity); err == nil {
		s.identity = parseIdentity(out)
	}
	srv := s.units["nfs-server.service"]
	s.present = len(s.configured) > 0 || len(s.served) > 0 || srv.active == "active" || srv.file == "enabled"
	s.samba = gatherSamba(ctx, x, network)
	if !s.present && !s.samba.present {
		return s
	}
	switch {
	case s.units["firewalld.service"].active == "active":
		s.firewall = "firewalld"
		if res, err := x.run(ctx, CmdFirewalld, x.sudo); err == nil && res.ExitCode == 0 {
			s.zones = parseZones(res.Stdout)
		} else {
			s.notRead["firewall"] = rootNote(x)
		}
	case s.units["ufw.service"].active == "active":
		s.firewall = "ufw"
		if res, err := x.run(ctx, CmdUFW, x.sudo); err == nil && res.ExitCode == 0 {
			s.ufwStatus = res.Stdout
			s.ufwAllows = ufwAllows(res.Stdout, 2049, "NFS")
		} else {
			s.notRead["firewall"] = rootNote(x)
		}
	}
	if !s.present {
		return s
	}
	if out, err := x.out(ctx, CmdNfsdStats); err == nil {
		s.threads = netfs.NfsdThreads(out)
	}
	if srv.active == "active" {
		if out, err := x.out(ctx, CmdPoolSample(sampleSecs)); err == nil {
			first, second, sampled := strings.Cut(out, poolMarker+"\n")
			a, ok := netfs.ParsePoolStats(first)
			if ok {
				p := a
				if sampled {
					if b, ok := netfs.ParsePoolStats(second); ok {
						p = netfs.Pool{Packets: b.Packets - a.Packets, Enqueued: b.Enqueued - a.Enqueued, Woken: b.Woken - a.Woken, TimedOut: b.TimedOut - a.TimedOut}
						s.poolSecs = sampleSecs
					}
				}
				s.pool = &p
			}
		}
		if res, err := x.run(ctx, CmdVersions, x.sudo); err == nil && res.ExitCode == 0 {
			s.versions = netfs.ParseVersions(res.Stdout)
		} else {
			s.notRead["nfsd versions"] = rootNote(x)
		}
	}
	if out, err := x.out(ctx, CmdSELinux); err == nil {
		s.selinux, s.booleans = parseSELinux(out)
	}
	if paths := s.localPaths(); len(paths) > 0 {
		readLocalPaths(ctx, x, paths, s.paths, s.space, s.notRead)
	}
	return s
}

func rootNote(x exec) string {
	if x.sudo {
		return "sudo failed"
	}
	return "needs root: set vars.sudo or become_credentials"
}

// localPaths are the export paths nav may look at: absolute, and not on a
// network mount.
func (s *server) localPaths() []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range append(append([]netfs.Export{}, s.served...), s.configured...) {
		p := e.Path
		if seen[p] || !strings.HasPrefix(p, "/") || s.onNetworkFS(p) {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func (s *server) onNetworkFS(p string) bool {
	for _, mp := range s.networkFSs {
		if p == mp || strings.HasPrefix(p, strings.TrimSuffix(mp, "/")+"/") {
			return true
		}
	}
	return false
}

func atoi64(s string) int64 {
	var n int64
	_, _ = fmt.Sscan(s, &n)
	return n
}

// parseZones reads firewall-cmd --list-all-zones.
func parseZones(s string) map[string]fwZone {
	out := map[string]fwZone{}
	var name string
	var z fwZone
	flush := func() {
		if name != "" {
			out[name] = z
		}
	}
	for _, line := range strings.Split(s, "\n") {
		if line != "" && line[0] != ' ' && line[0] != '\t' {
			flush()
			f := strings.Fields(line)
			name, z = f[0], fwZone{active: strings.Contains(line, "(active)")}
			continue
		}
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		switch k {
		case "services":
			z.services = strings.Fields(v)
		case "ports":
			z.ports = strings.Fields(v)
		case "interfaces":
			z.interfaces = strings.Fields(v)
		case "sources":
			z.sources = strings.Fields(v)
		case "target":
			z.accept = strings.TrimSpace(v) == "ACCEPT"
		}
		if (k == "interfaces" || k == "sources") && strings.TrimSpace(v) != "" {
			z.active = true
		}
	}
	flush()
	return out
}

func (z fwZone) allows(service, port string) bool {
	if z.accept {
		return true
	}
	for _, s := range z.services {
		if s == service {
			return true
		}
	}
	for _, p := range z.ports {
		if p == port {
			return true
		}
	}
	return false
}

// ufwAllows reports whether "ufw status" output has an ALLOW rule that
// covers TCP port, either by port (2049, 445/tcp, 139,445/tcp, 440:450/tcp),
// by one of the application profiles named (Samba), or for any port
// ("Anywhere ALLOW <source>"). An inactive ufw allows everything.
func ufwAllows(s string, port int, apps ...string) bool {
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) == "Status: inactive" {
			return true
		}
		// "Samba (v6)  ALLOW  Anywhere (v6)": drop the IPv6 markers.
		f := slices.DeleteFunc(strings.Fields(line), func(w string) bool { return w == "(v6)" })
		if len(f) < 2 || f[1] != "ALLOW" {
			continue
		}
		to := f[0]
		if to == "Anywhere" || slices.ContainsFunc(apps, func(a string) bool { return strings.EqualFold(a, to) }) {
			return true
		}
		spec, proto, _ := strings.Cut(to, "/")
		if proto != "" && proto != "tcp" {
			continue
		}
		for _, p := range strings.Split(spec, ",") {
			lo, hi, isRange := strings.Cut(p, ":")
			if !isRange {
				hi = lo
			}
			a, err1 := strconv.Atoi(lo)
			b, err2 := strconv.Atoi(hi)
			if err1 == nil && err2 == nil && a <= port && port <= b {
				return true
			}
		}
	}
	return false
}

func parseSELinux(s string) (string, map[string]bool) {
	mode := ""
	b := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
		line = strings.TrimSpace(line)
		if k, v, ok := strings.Cut(line, " --> "); ok {
			b[k] = v == "on"
		} else if mode == "" && line != "" {
			mode = line
		}
	}
	return mode, b
}

func parseIdentity(s string) identity {
	var id identity
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "dnsdomain="):
			id.dnsDomain = strings.TrimPrefix(line, "dnsdomain=")
		case strings.HasPrefix(line, "NTPSynchronized="):
			id.ntpSynced = strings.TrimPrefix(line, "NTPSynchronized=")
		case line == "keytab=yes":
			id.keytab = true
		default:
			if k, v, ok := strings.Cut(line, "="); ok && strings.EqualFold(strings.TrimSpace(k), "domain") {
				id.idmapDomain = strings.TrimSpace(v)
			}
		}
	}
	return id
}

// --- server checks ---

func (s *server) checks(maxPrefix int, h *host) []module.CheckResult {
	return []module.CheckResult{
		s.checkRunning(),
		s.checkExports(maxPrefix),
		s.checkDrift(),
		s.checkThreads(),
		s.checkVersions(),
		s.checkFirewall(),
		s.checkSpace(h.fsWarn, h.fsFail),
		s.checkSELinux(),
	}
}

func (s *server) checkRunning() module.CheckResult {
	v := newVerdict()
	srv := s.units["nfs-server.service"]
	if len(s.configured) > 0 && srv.active != "active" {
		v.add(module.StatusFail, "/etc/exports exports %d path(s) but nfs-server is %s", len(s.configured), orUnknown(srv.active))
	}
	if srv.active == "active" && (s.versions == nil || s.versions["3"]) {
		rb, rbs := s.units["rpcbind.service"], s.units["rpcbind.socket"]
		if rb.active != "active" && rbs.active != "active" {
			v.add(module.StatusWarn, "NFSv3 is served but rpcbind is %s: v3 clients cannot find mountd or the lock manager", orUnknown(rb.active))
		}
	}
	msg := "nfs-server is " + orUnknown(srv.active)
	if s.threads > 0 {
		msg += fmt.Sprintf(" with %d threads", s.threads)
	}
	if len(s.served) > 0 {
		msg += fmt.Sprintf(", serving %d export entries", len(s.served))
	}
	for k, why := range s.notRead {
		v.add(module.StatusSkip, "%s not read: %s", k, why)
	}
	sort.Strings(v.notes)
	r := v.result("nfs.server-running", msg)
	if r.Status == module.StatusSkip {
		r.Status = module.StatusPass
		r.Message = msg + "; " + r.Message
	}
	return r
}

func (s *server) checkExports(maxPrefix int) module.CheckResult {
	v := newVerdict()
	exports := s.served
	src := "served"
	if len(exports) == 0 {
		exports, src = s.configured, "configured"
	}
	for _, e := range exports {
		who := e.Path + " to " + e.Client
		p, isNet := e.Prefix()
		wide := e.World() || isNet && p.Addr().Is4() && p.Bits() < maxPrefix
		switch {
		case e.Has("no_root_squash") && wide:
			v.add(module.StatusFail, "%s has no_root_squash: root on any of those clients is root on the export", who)
		case e.Has("no_root_squash"):
			v.add(module.StatusWarn, "%s has no_root_squash", who)
		}
		if e.Has("rw") && e.World() {
			v.add(module.StatusFail, "%s is read-write to everyone", who)
		} else if e.Has("rw") && wide {
			v.add(module.StatusWarn, "%s is read-write to a network wider than /%d", who, maxPrefix)
		}
		if e.Has("insecure") {
			v.add(module.StatusWarn, "%s allows insecure (unprivileged) client ports", who)
		}
		if e.Has("async") {
			v.add(module.StatusWarn, "%s is async: writes the server acknowledged are lost if it crashes", who)
		}
		if e.Path == "/" {
			v.add(module.StatusWarn, "%s exports the root file system", who)
		}
		if pi, ok := s.paths[e.Path]; ok && !pi.exists {
			v.add(module.StatusFail, "%s: the path does not exist on the server", who)
		}
		if s.onNetworkFS(e.Path) {
			v.add(module.StatusWarn, "%s re-exports a network file system (nav did not look inside it)", who)
		}
	}
	dedupe(v)
	return v.result("nfs.exports", fmt.Sprintf("%d %s export entries, none open too widely", len(exports), src))
}

func dedupe(v *verdict) {
	seen := map[string]bool{}
	kept := v.notes[:0]
	for _, n := range v.notes {
		if !seen[n] {
			seen[n] = true
			kept = append(kept, n)
		}
	}
	v.notes = kept
}

func (s *server) checkDrift() module.CheckResult {
	v := newVerdict()
	if s.units["nfs-server.service"].active != "active" {
		return skip("nfs.exports-drift", "nfs-server is not running")
	}
	for _, k := range netfs.Diff(s.configured, s.served) {
		v.add(module.StatusWarn, "/etc/exports has %s but the server does not serve it (exportfs -ra not run?)", k)
	}
	for _, k := range netfs.Diff(s.served, s.configured) {
		v.add(module.StatusWarn, "the server serves %s, which /etc/exports does not list (exported by hand?)", k)
	}
	return v.result("nfs.exports-drift", "what is served matches /etc/exports")
}

func (s *server) checkThreads() module.CheckResult {
	if s.pool == nil {
		return skip("nfs.threads", "nfsd pool statistics not read")
	}
	v := newVerdict()
	p := *s.pool
	when := "since the server started"
	if s.poolSecs > 0 {
		when = fmt.Sprintf("in the last %ds", s.poolSecs)
	}
	if p.Enqueued >= 100 && float64(p.Waited()) > 0.1*float64(p.Enqueued) {
		v.add(module.StatusWarn, "%d of %d requests %s found no idle nfsd thread (%d threads): raise threads in /etc/nfs.conf [nfsd]", p.Waited(), p.Enqueued, when, s.threads)
	}
	return v.result("nfs.threads", fmt.Sprintf("%d nfsd threads keep up (%d requests %s)", s.threads, p.Enqueued, when))
}

func (s *server) checkVersions() module.CheckResult {
	if s.versions == nil {
		why := s.notRead["nfsd versions"]
		if why == "" {
			why = "nfs-server is not running"
		}
		return skip("nfs.versions", why)
	}
	v := newVerdict()
	var on []string
	for _, ver := range []string{"2", "3", "4", "4.0", "4.1", "4.2"} {
		if s.versions[ver] {
			on = append(on, ver)
		}
	}
	if s.versions["2"] {
		v.add(module.StatusWarn, "NFSv2 is enabled")
	}
	if s.versions["4"] && !s.versions["4.1"] && !s.versions["4.2"] {
		v.add(module.StatusWarn, "of NFSv4 only 4.0 is enabled; 4.1 and 4.2 add sessions and better recovery")
	}
	allKrb := len(s.served) > 0
	for _, e := range s.served {
		if !strings.HasPrefix(e.Options["sec"], "krb5") {
			allKrb = false
		}
	}
	if allKrb && s.versions["3"] {
		v.add(module.StatusWarn, "every export needs Kerberos but NFSv3 is still on")
	}
	return v.result("nfs.versions", "serving NFS "+strings.Join(on, ", "))
}

func (s *server) exportsBeyondLoopback() bool {
	for _, e := range s.served {
		if p, ok := e.Prefix(); ok && p.Addr().IsLoopback() {
			continue
		}
		return true
	}
	return false
}

func (s *server) checkFirewall() module.CheckResult {
	switch {
	case s.firewall == "":
		return skip("nfs.firewall", "no active firewalld or ufw")
	case !s.exportsBeyondLoopback():
		return skip("nfs.firewall", "nothing exported beyond this host")
	case s.notRead["firewall"] != "":
		return skip("nfs.firewall", s.firewall+" rules not read: "+s.notRead["firewall"])
	}
	v := newVerdict()
	v3 := s.versions == nil || s.versions["3"]
	if s.firewall == "ufw" {
		if !s.ufwAllows {
			v.add(module.StatusFail, "ufw is active and does not allow 2049")
		}
		return v.result("nfs.firewall", "ufw allows NFS")
	}
	var allow, block []string
	for _, name := range sortedKeys(s.zones) {
		z := s.zones[name]
		if !z.active || z.containerOnly() {
			continue
		}
		if z.allows("nfs", "2049/tcp") {
			allow = append(allow, name)
			if v3 && (!z.allows("mountd", "20048/tcp") || !z.allows("rpc-bind", "111/tcp")) {
				v.add(module.StatusWarn, "firewalld zone %s allows nfs but not mountd and rpc-bind, which NFSv3 clients need", name)
			}
		} else {
			block = append(block, name)
		}
	}
	switch {
	case len(allow) == 0:
		v.add(module.StatusFail, "firewalld is active and no active zone allows nfs (2049/tcp)")
	case len(block) > 0:
		v.add(module.StatusWarn, "firewalld zones %s do not allow nfs; clients reaching the server through them are blocked", strings.Join(block, ", "))
	}
	return v.result("nfs.firewall", "firewalld allows nfs in "+strings.Join(allow, ", "))
}

func (s *server) checkSpace(warn, fail float64) module.CheckResult {
	if len(s.space) == 0 {
		return skip("nfs.export-space", "no local export paths read")
	}
	v := newVerdict()
	for _, p := range sortedKeys(s.space) {
		u := s.space[p]
		switch {
		case u.usedPct >= fail:
			v.add(module.StatusFail, "export %s (on %s) is %.0f%% full: clients get ENOSPC", p, u.mount, u.usedPct)
		case u.usedPct >= warn:
			v.add(module.StatusWarn, "export %s (on %s) is %.0f%% full", p, u.mount, u.usedPct)
		}
	}
	dedupe(v)
	return v.result("nfs.export-space", "exported file systems have room")
}

func (s *server) checkSELinux() module.CheckResult {
	if s.selinux != "Enforcing" {
		return skip("nfs.selinux", "SELinux is not enforcing")
	}
	if s.booleans["nfs_export_all_rw"] && s.booleans["nfs_export_all_ro"] {
		return module.CheckResult{ID: "nfs.selinux", Status: module.StatusPass, Message: "nfs_export_all_rw and nfs_export_all_ro are on, so any label can be exported"}
	}
	v := newVerdict()
	for _, p := range sortedKeys(s.paths) {
		pi := s.paths[p]
		if pi.exists && !strings.Contains(pi.label, ":nfs_t:") && !strings.Contains(pi.label, ":public_content") {
			v.add(module.StatusWarn, "export %s is labelled %s and the nfs_export_all booleans are off: clients get permission denied", p, pi.label)
		}
	}
	return v.result("nfs.selinux", "export paths are labelled for NFS")
}

// --- identity checks, client and server ---

func (h *host) krb5() (mounts, exports []string) {
	for _, m := range h.mounts {
		if strings.HasPrefix(m.Sec, "krb5") {
			mounts = append(mounts, m.MountPoint)
		}
	}
	if h.server != nil {
		for _, e := range h.server.served {
			if strings.HasPrefix(e.Options["sec"], "krb5") {
				exports = append(exports, e.Path)
			}
		}
	}
	return mounts, exports
}

func (h *host) checkIdmap() module.CheckResult {
	mounts, exports := h.krb5()
	if len(mounts)+len(exports) == 0 {
		return skip("nfs.idmap", "no Kerberos NFS (with sec=sys the kernel sends numeric IDs)")
	}
	v := newVerdict()
	id := h.identity()
	domain := id.idmapDomain
	if domain == "" {
		domain = id.dnsDomain
	}
	if domain == "" {
		v.add(module.StatusWarn, "Kerberos NFS in use but neither idmapd.conf Domain nor the DNS domain is set: users map to nobody unless both ends fall back to the same default")
	} else if id.idmapDomain != "" && id.dnsDomain != "" && !strings.EqualFold(id.idmapDomain, id.dnsDomain) {
		v.add(module.StatusWarn, "idmapd.conf Domain %s differs from the DNS domain %s; every client and server must use the same one", id.idmapDomain, id.dnsDomain)
	}
	return v.result("nfs.idmap", "NFSv4 ID mapping domain is "+domain)
}

func (h *host) checkKerberos() module.CheckResult {
	mounts, exports := h.krb5()
	if len(mounts)+len(exports) == 0 {
		return skip("nfs.kerberos", "no sec=krb5 mounts or exports")
	}
	v := newVerdict()
	id := h.identity()
	if !id.keytab {
		v.add(module.StatusFail, "sec=krb5 in use but /etc/krb5.keytab does not exist")
	}
	if len(mounts) > 0 {
		gssd, proxy := h.units["rpc-gssd.service"], h.units["gssproxy.service"]
		if h.units == nil {
			v.add(module.StatusSkip, "systemd units not read, so whether rpc-gssd or gssproxy runs for %s is unknown", strings.Join(mounts, ", "))
		} else if gssd.active != "active" && proxy.active != "active" {
			v.add(module.StatusFail, "Kerberos mounts %s but neither rpc-gssd nor gssproxy is running", strings.Join(mounts, ", "))
		}
	}
	if len(exports) > 0 && h.server.units["gssproxy.service"].active != "active" {
		v.add(module.StatusFail, "Kerberos exports %s but gssproxy is not running", strings.Join(exports, ", "))
	}
	if id.ntpSynced == "no" {
		v.add(module.StatusWarn, "the clock is not NTP-synchronized; Kerberos fails beyond 5 minutes of skew")
	}
	return v.result("nfs.kerberos", "Kerberos NFS has its keytab, helpers and a synchronized clock")
}

func (h *host) identity() identity {
	if h.server != nil {
		return h.server.identity
	}
	return identity{}
}

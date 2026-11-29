// Package netfs is Navigator's network file system module: NFS client
// mounts on Linux hosts (phase S1 of docs/network-storage.md).
//
// It never opens a path on a network mount. A hard NFS mount whose server
// is gone blocks every process that touches it, unkillably, so everything
// comes from kernel memory (/proc/self/mountinfo and mountstats), local
// files (/etc/fstab), the kernel log, systemd, and TCP connects to the
// servers. A test enforces this on every command the module runs.
package netfs

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jeubanks/navigator/pkg/collector"
	"github.com/jeubanks/navigator/pkg/collector/protocol"
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/netfs"
	"github.com/jeubanks/navigator/pkg/transport"
)

func init() { module.Register(New()) }

// Module implements module.Collector and module.Checker.
type Module struct{}

// New returns the netfs module.
func New() *Module { return &Module{} }

// Info implements module.Module.
func (*Module) Info() module.Info {
	return module.Info{
		Name:            "netfs",
		Description:     "NFS client mounts on Linux hosts: options, server health from kernel counters and logs, fstab, helpers",
		Kinds:           []inventory.Kind{inventory.KindHost},
		Platforms:       []string{"linux"},
		DefaultPlatform: "linux",
	}
}

// Commands. Exported so fixtures can be keyed on them; none of them opens
// a path on a network mount.
const (
	CmdMountinfo  = "cat /proc/self/mountinfo"
	CmdMountstats = "cat /proc/self/mountstats"
	CmdFstab      = "cat /etc/fstab"
	CmdUnits      = "systemctl show -p Id -p LoadState -p ActiveState rpcbind.service rpc-statd.service nfs-idmapd.service rpc-gssd.service gssproxy.service 2>/dev/null; true"
	CmdKlog       = "journalctl -k -b --no-pager -q -o short-unix -n 500 -g '" + netfs.KlogPattern + "'"
	sampleMarker  = "%%nav-sample%%"
)

// CmdSample reads mountstats twice, secs apart.
func CmdSample(secs int) string {
	return fmt.Sprintf("cat /proc/self/mountstats; sleep %d; echo '%s'; cat /proc/self/mountstats", secs, sampleMarker)
}

// endpoint is a server address and port to probe.
type endpoint struct {
	addr string
	port int
}

var safeHost = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)

// CmdReach TCP-connects to each endpoint with bash's /dev/tcp (no nc
// needed), each bounded by timeout, and prints "addr port ok|fail ms".
func CmdReach(eps []endpoint, timeoutS int) string {
	var b strings.Builder
	b.WriteString("command -v bash >/dev/null 2>&1 && command -v timeout >/dev/null 2>&1 || { echo 'noprobe'; exit 0; }; ")
	for _, e := range eps {
		fmt.Fprintf(&b, `s=$(date +%%s%%N); if timeout %d bash -c 'exec 3<>/dev/tcp/%s/%d' 2>/dev/null; then r=ok; else r=fail; fi; echo "%s %d $r $(( ($(date +%%s%%N) - s) / 1000000 ))"; `,
			timeoutS, e.addr, e.port, e.addr, e.port)
	}
	return strings.TrimSpace(b.String())
}

// CmdRPCPing sends an ONC RPC NULL call (procedure 0, which does nothing)
// for NFS version vers to each endpoint over TCP and prints
// "addr port <reply hex>". bash's printf writes the 44-byte call; the
// first 28 bytes of the reply say whether the NFS service answered.
func CmdRPCPing(eps []endpoint, vers []int, timeoutS int) string {
	var b strings.Builder
	b.WriteString("command -v bash >/dev/null 2>&1 && command -v timeout >/dev/null 2>&1 && command -v od >/dev/null 2>&1 || { echo 'noprobe'; exit 0; }; ")
	for i, e := range eps {
		call := `\200\000\000\050\000\000\000\001\000\000\000\000\000\000\000\002\000\001\206\243\000\000\000\00` +
			strconv.Itoa(vers[i]) + strings.Repeat(`\000`, 20)
		fmt.Fprintf(&b, `r=$(timeout %d bash -c 'exec 3<>/dev/tcp/%s/%d || exit 2; printf "%s" >&3; head -c 28 <&3 | od -An -tx1' 2>/dev/null | tr -d ' \n'); echo "%s %d ${r:-none}"; `,
			timeoutS, e.addr, e.port, call, e.addr, e.port)
	}
	return strings.TrimSpace(b.String())
}

// rpcVerdict reads a NULL reply: ok, a version the server does not serve,
// or no usable answer.
func rpcVerdict(hex string) string {
	if len(hex) < 56 {
		return "no answer"
	}
	switch {
	case hex[16:24] != "00000001":
		return "not an RPC reply"
	case hex[24:32] != "00000000":
		return "call denied"
	}
	switch hex[48:56] {
	case "00000000":
		return "ok"
	case "00000001":
		return "NFS not served on this port"
	case "00000002":
		return "this NFS version is not served"
	}
	return "error " + hex[48:56]
}

// Defaults for the checks; vars override them.
const (
	defaultSampleS     = 5
	defaultRetransPct  = 1.0
	defaultRTTWarnMS   = 20.0
	defaultProbeTimeoS = 2
	minOpsForAverage   = 100 // since-mount averages need this many calls
	minOpsInSample     = 10
)

type unit struct{ load, active, file string }

// host is what was read from one target.
type host struct {
	mounts      []netfs.Mount // NFS
	fstab       []netfs.FstabEntry
	smb         smbClient
	sample      map[string]*netfs.MountStats // differences, by mount point
	sampleSecs  int
	events      []netfs.Event
	units       map[string]unit
	reach       map[string]reachResult // "addr:port"
	rpc         map[string]string      // "addr:port" -> rpcVerdict
	unavailable map[string]string
	server      *server
	fsWarn      float64
	fsFail      float64
	x           exec
	uid         int // -1 unknown
	collector   collectorRun
	statfs      map[string]protocol.Statfs
	reads       protocol.ReadProbeResult
	readRefused []string
	ignore      []string        // netfs_ignore_mounts
	ignoredDevs map[string]bool // devices of the host mounts it left out
	hostAddrs   []string
	fqdn        string
	clock       int64
}

type reachResult struct {
	OK bool  `json:"ok"`
	MS int64 `json:"ms"`
}

type exec struct {
	tr   transport.Transport
	sudo bool
}

func (x exec) run(ctx context.Context, cmd string, root bool) (transport.Result, error) {
	if root {
		if p, ok := x.tr.(transport.Privileged); ok {
			return p.RunPrivileged(ctx, cmd)
		}
		return x.tr.Run(ctx, "sudo -n "+cmd)
	}
	return x.tr.Run(ctx, cmd)
}

func (x exec) out(ctx context.Context, cmd string) (string, error) {
	res, err := x.run(ctx, cmd, false)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("%s: exit %d: %s", strings.Fields(cmd)[0], res.ExitCode, firstLine(res.Stderr))
	}
	return res.Stdout, nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// ErrNotLinuxController is returned for a local target on a machine that is
// not Linux.
var ErrNotLinuxController = errors.New("the local transport reads network mounts only when nav runs on Linux")

func gather(ctx context.Context, env *module.Env, checks bool) (*host, error) {
	tr, err := env.Transport(ctx)
	if err != nil {
		return nil, err
	}
	if _, local := tr.(transport.Local); local && runtime.GOOS != "linux" {
		return nil, fmt.Errorf("%w (this machine is %s)", ErrNotLinuxController, runtime.GOOS)
	}
	vars := env.Target.Vars
	x := exec{tr: tr, sudo: boolVar(vars, "sudo", false) || env.Target.BecomeCredentials != ""}
	// units stays nil until CmdUnits is read: checks that rest on it skip.
	h := &host{unavailable: map[string]string{}, reach: map[string]reachResult{}, x: x, uid: -1}
	h.readHostID(ctx, x)

	mi, err := x.out(ctx, CmdMountinfo)
	if err != nil {
		return nil, err
	}
	h.fsWarn = floatVar(vars, "fs_warn_pct", 85)
	h.fsFail = floatVar(vars, "fs_fail_pct", 95)
	ignore := stringsVar(vars, "netfs_ignore_mounts")
	h.ignore, h.ignoredDevs = ignore, map[string]bool{}
	var network []string
	for _, m := range netfs.ParseMountinfo(mi) {
		network = append(network, m.MountPoint)
		if matchAny(ignore, m.MountPoint) {
			if m.Dev != "" {
				h.ignoredDevs[m.Dev] = true
			}
			continue
		}
		if netfs.IsNFS(m.Type) {
			h.mounts = append(h.mounts, m)
		} else {
			h.smb.mounts = append(h.smb.mounts, m)
		}
	}
	h.sampleSecs = intVar(vars, "netfs_sample_s", defaultSampleS)
	if !checks || h.sampleSecs < 0 {
		h.sampleSecs = 0
	}
	h.sampleSecs = min(h.sampleSecs, 30)
	// The server side samples its thread pool while the client side
	// samples mountstats.
	serverDone := make(chan *server, 1)
	go func() { serverDone <- gatherServer(ctx, x, h.sampleSecs, network) }()
	defer func() { h.server = <-serverDone }()
	if fs, err := x.out(ctx, CmdFstab); err == nil {
		for _, e := range netfs.ParseFstab(fs) {
			switch {
			case matchAny(ignore, e.File):
			case netfs.IsNFS(e.Type):
				h.fstab = append(h.fstab, e)
			default:
				h.smb.fstab = append(h.smb.fstab, e)
			}
		}
	} else {
		h.unavailable["fstab"] = err.Error()
	}
	markFstab(h.mounts, h.fstab)
	markFstab(h.smb.mounts, h.smb.fstab)
	if len(h.smb.mounts) > 0 || len(h.smb.fstab) > 0 {
		h.readSMB(ctx, x, network)
	}
	if len(h.mounts) == 0 && len(h.fstab) == 0 {
		h.readKlog(ctx, x)
		h.runCollector(ctx, env, x, checks)
		if len(h.mounts) > 0 {
			// Only containers or services mount NFS here: their mounts are
			// checked too, and locking and Kerberos need the client units.
			h.readUnits(ctx, x)
		}
		if checks && len(h.smb.mounts)+len(h.mounts) > 0 && boolVar(vars, "netfs_probe_reachability", true) {
			h.probe(ctx, x, intVar(vars, "nfs_probe_timeout_s", defaultProbeTimeoS))
		}
		return h, nil
	}

	// Counters: one reading for facts, two for checks.
	if len(h.mounts) > 0 {
		cmd := CmdMountstats
		if h.sampleSecs > 0 {
			cmd = CmdSample(h.sampleSecs)
		}
		if out, err := x.out(ctx, cmd); err != nil {
			h.unavailable["mountstats"] = err.Error()
		} else {
			first, second, sampled := strings.Cut(out, sampleMarker+"\n")
			now := netfs.ParseMountstats(first)
			if sampled {
				later := netfs.ParseMountstats(second)
				h.sample = map[string]*netfs.MountStats{}
				for mp, s := range later {
					if e, ok := now[mp]; ok {
						h.sample[mp] = s.Sub(e, float64(h.sampleSecs)) // host mounts: key is the mount point
					}
				}
				now = later
			}
			for i := range h.mounts {
				h.mounts[i].Stats = now[h.mounts[i].MountPoint]
			}
		}
	}

	h.readUnits(ctx, x)
	h.readKlog(ctx, x)
	h.runCollector(ctx, env, x, checks)

	if checks && boolVar(vars, "netfs_probe_reachability", true) {
		h.probe(ctx, x, intVar(vars, "nfs_probe_timeout_s", defaultProbeTimeoS))
	}
	return h, nil
}

func (h *host) readUnits(ctx context.Context, x exec) {
	if out, err := x.out(ctx, CmdUnits); err == nil {
		h.units = parseUnits(out)
	} else {
		h.unavailable["services"] = err.Error()
	}
}

func (h *host) readKlog(ctx context.Context, x exec) {
	res, err := x.run(ctx, CmdKlog, false)
	denied := func(r transport.Result) bool {
		return strings.Contains(r.Stderr, "No journal files were opened") || strings.Contains(r.Stderr, "insufficient permissions") ||
			strings.Contains(r.Stderr, "not seeing messages from other users")
	}
	if err == nil && denied(res) && x.sudo {
		res, err = x.run(ctx, CmdKlog, true)
	}
	switch {
	case err != nil:
		h.unavailable["kernel log"] = err.Error()
	case strings.TrimSpace(res.Stdout) == "" && denied(res):
		h.unavailable["kernel log"] = "journal not readable by this user; set vars.sudo or become_credentials"
	case res.ExitCode == 0, res.ExitCode == 1 && strings.TrimSpace(res.Stderr) == "":
		// journalctl -g exits 1 when nothing matched, saying nothing.
		h.events = netfs.ParseKlog(res.Stdout)
	default:
		// Missing journalctl (127), one without -g (systemd before 237,
		// RHEL 7: "invalid option"), or built without pattern support.
		why := firstLine(strings.TrimSpace(res.Stderr))
		if why == "" {
			why = "no message"
		}
		h.unavailable["kernel log"] = fmt.Sprintf("journalctl -k -g exit %d: %s", res.ExitCode, why)
	}
}

// klogUnread turns a pass that rests on the kernel log into a skip when
// the log could not be read: no messages read is not no messages logged.
func (h *host) klogUnread(r module.CheckResult) module.CheckResult {
	why, ok := h.unavailable["kernel log"]
	if ok && r.Status == module.StatusPass {
		r.Status = module.StatusSkip
		r.Message = "kernel log not read (" + why + ")"
	}
	return r
}

func markFstab(mounts []netfs.Mount, fstab []netfs.FstabEntry) {
	for i := range mounts {
		for _, e := range fstab {
			if e.File == mounts[i].MountPoint {
				mounts[i].InFstab = true
			}
		}
	}
}

func (h *host) probe(ctx context.Context, x exec, timeoutS int) {
	seen := map[string]bool{}
	var eps []endpoint
	all := append(append([]netfs.Mount{}, h.mounts...), h.smb.mounts...)
	for i := range all {
		m := &all[i]
		addr := m.Address()
		if a, err := netip.ParseAddr(addr); err == nil {
			addr = a.String()
		} else if !safeHost.MatchString(addr) {
			continue
		}
		key := addr + ":" + strconv.Itoa(m.Port())
		if !seen[key] {
			seen[key] = true
			eps = append(eps, endpoint{addr, m.Port()})
		}
	}
	if len(eps) == 0 {
		return
	}
	out, err := x.out(ctx, CmdReach(eps, timeoutS))
	if err != nil {
		h.unavailable["reachability"] = err.Error()
		return
	}
	if strings.TrimSpace(out) == "noprobe" {
		h.unavailable["reachability"] = "bash or timeout missing on the host"
		return
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		ms, _ := strconv.ParseInt(f[3], 10, 64)
		h.reach[f[0]+":"+f[1]] = reachResult{OK: f[2] == "ok", MS: ms}
	}
	// NFS endpoints that connect also get an RPC NULL call, in the
	// highest NFS version their mounts use.
	var rpcEps []endpoint
	var vers []int
	for _, e := range eps {
		if !h.reach[e.addr+":"+strconv.Itoa(e.port)].OK {
			continue
		}
		v := 0
		for _, m := range h.mounts {
			if m.Address() == e.addr && m.Port() == e.port {
				if n, _ := strconv.Atoi(strings.SplitN(m.Version, ".", 2)[0]); n > v {
					v = n
				}
			}
		}
		if v == 3 || v == 4 {
			rpcEps, vers = append(rpcEps, e), append(vers, v)
		}
	}
	if len(rpcEps) == 0 {
		return
	}
	out, err = x.out(ctx, CmdRPCPing(rpcEps, vers, timeoutS))
	if err != nil || strings.TrimSpace(out) == "noprobe" {
		return
	}
	h.rpc = map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if f := strings.Fields(line); len(f) == 3 {
			h.rpc[f[0]+":"+f[1]] = rpcVerdict(f[2])
		}
	}
}

func parseUnits(s string) map[string]unit {
	out := map[string]unit{}
	var id string
	var u unit
	flush := func() {
		if id != "" {
			out[id] = u
		}
		id, u = "", unit{}
	}
	for _, line := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			if strings.TrimSpace(line) == "" {
				flush()
			}
			continue
		}
		switch k {
		case "Id":
			flush()
			id = v
		case "LoadState":
			u.load = v
		case "ActiveState":
			u.active = v
		case "UnitFileState":
			u.file = v
		}
	}
	flush()
	return out
}

// Collect implements module.Collector.
func (*Module) Collect(ctx context.Context, env *module.Env) (*module.Facts, error) {
	h, err := gather(ctx, env, false)
	if err != nil {
		return nil, err
	}
	data := map[string]any{"nfs_mounts": toAny(h.mounts)}
	if len(h.fstab) > 0 {
		var f []map[string]any
		for _, e := range h.fstab {
			f = append(f, map[string]any{"source": e.Spec, "mountpoint": e.File, "type": e.Type, "options": e.Options})
		}
		data["fstab"] = f
	}
	if len(h.units) > 0 {
		u := map[string]any{}
		for id, s := range h.units {
			if s.load != "not-found" {
				u[id] = s.active
			}
		}
		data["services"] = u
	}
	if len(h.events) > 0 {
		ev := h.events
		if len(ev) > 20 {
			ev = ev[len(ev)-20:]
		}
		data["kernel_events"] = toAny(ev)
	}
	if s := h.server; s != nil && s.present {
		srv := map[string]any{
			"state":    s.units["nfs-server.service"].active,
			"exports":  toAny(s.served),
			"threads":  s.threads,
			"firewall": s.firewall,
		}
		if len(s.configured) > 0 {
			srv["configured"] = toAny(s.configured)
		}
		if s.versions != nil {
			srv["versions"] = s.versions
		}
		if len(s.notRead) > 0 {
			srv["unavailable"] = toAny(s.notRead)
		}
		data["nfs_server"] = srv
	}
	if h.collector.Ran || h.collector.Error != "" {
		data["collector"] = toAny(h.collector)
	}
	if len(h.unavailable) > 0 {
		data["unavailable"] = toAny(h.unavailable)
	}
	return &module.Facts{Data: data}, nil
}

// --- checks ---

// now is replaced in tests.
var now = time.Now

// Check implements module.Checker.
func (*Module) Check(ctx context.Context, env *module.Env) ([]module.CheckResult, error) {
	h, err := gather(ctx, env, true)
	if err != nil {
		return nil, err
	}
	vars := env.Target.Vars
	client := len(h.mounts) > 0 || len(h.fstab) > 0
	srv := h.server != nil && h.server.present
	smbClient := len(h.smb.mounts) > 0 || len(h.smb.fstab) > 0
	samba := h.server != nil && h.server.samba != nil && h.server.samba.present
	if !client && !srv && !smbClient && !samba {
		return []module.CheckResult{skip("netfs.mounts", "no NFS or SMB mounts, exports or shares")}, nil
	}
	var out []module.CheckResult
	if client {
		out = append(out, h.clientChecks(vars)...)
	}
	if srv {
		out = append(out, h.server.checks(intVar(vars, "nfs_export_max_prefix", defaultExportPrefix), h)...)
	}
	if client || srv {
		out = append(out, h.checkIdmap(), h.checkKerberos())
	}
	if smbClient {
		out = append(out, h.smbChecks(vars)...)
	}
	if samba {
		out = append(out, h.server.samba.checks(vars, h)...)
	}
	if len(h.statfs) > 0 {
		out = append(out, h.checkStatProbe(floatVar(vars, "nfs_rtt_warn_ms", defaultRTTWarnMS)))
	}
	switch {
	case len(h.reads) > 0 || len(h.readRefused) > 0:
		out = append(out, h.checkReadProbe(floatVar(vars, "netfs_read_min_mibps", 0)))
	case len(stringsVar(vars, "netfs_read_probe")) > 0:
		why := h.collector.Reason
		if why == "" {
			why = h.collector.Error
		}
		out = append(out, skip("netfs.read-probe", "netfs_read_probe needs the collector: "+orUnknown(why)))
	}
	if h.collector.Ran {
		r := module.CheckResult{ID: "netfs.collector-sandbox", Status: module.StatusPass}
		var warn bool
		if warn, r.Message = collector.SandboxVerdict(h.collector.Sandbox); warn {
			r.Status = module.StatusWarn
		}
		out = append(out, r)
	}
	var latency module.CheckResult
	for _, r := range out {
		if r.ID == "nfs.latency" {
			latency = r
		}
	}
	h.attachJoin(out, latency)
	return out, nil
}

const defaultExportPrefix = 24

func (h *host) clientChecks(vars map[string]any) []module.CheckResult {
	return []module.CheckResult{
		h.checkMounts(),
		h.checkNotResponding(),
		h.checkRetrans(floatVar(vars, "nfs_retrans_warn_pct", defaultRetransPct)),
		h.checkLatency(floatVar(vars, "nfs_rtt_warn_ms", defaultRTTWarnMS)),
		h.checkBacklog(),
		h.checkStale(),
		h.checkOptions(),
		h.checkFstab(),
		h.checkLocking(),
		h.checkReachable(),
	}
}

type verdict struct {
	status module.Status
	notes  []string
}

func newVerdict() *verdict { return &verdict{status: module.StatusPass} }

func rank(s module.Status) int {
	return map[module.Status]int{module.StatusPass: 0, module.StatusSkip: 1, module.StatusWarn: 2, module.StatusFail: 3, module.StatusError: 4}[s]
}

func (v *verdict) add(s module.Status, format string, args ...any) {
	if rank(s) > rank(v.status) {
		v.status = s
	}
	v.notes = append(v.notes, fmt.Sprintf(format, args...))
}

func (v *verdict) result(id, ok string) module.CheckResult {
	r := module.CheckResult{ID: id, Status: v.status, Message: ok}
	if len(v.notes) > 0 {
		r.Message = strings.Join(v.notes, "; ")
		r.Details = map[string]any{"problems": v.notes}
	}
	return r
}

func skip(id, msg string) module.CheckResult {
	return module.CheckResult{ID: id, Status: module.StatusSkip, Message: msg}
}

func (h *host) checkMounts() module.CheckResult {
	var parts []string
	for _, m := range h.mounts {
		part := fmt.Sprintf("%s (%s v%s)", m.Label(), m.Source, m.Version)
		if len(m.UsedBy) > 0 {
			part += ", also seen by " + strings.Join(m.UsedBy, ", ")
		}
		parts = append(parts, part)
	}
	v := newVerdict()
	for k, why := range h.unavailable {
		v.add(module.StatusWarn, "%s not read: %s", k, why)
	}
	sort.Strings(v.notes)
	if len(parts) == 0 {
		return v.result("nfs.mounts", "no NFS file system mounted (fstab lists some)")
	}
	r := v.result("nfs.mounts", strings.Join(parts, ", "))
	if len(v.notes) > 0 {
		r.Message += "; mounts: " + strings.Join(parts, ", ")
	}
	return r
}

// mountsOf lists the mount points served by server (a name or address).
func (h *host) mountsOf(server string) []string {
	var out []string
	for _, m := range append(append([]netfs.Mount{}, h.mounts...), h.smb.mounts...) {
		if m.Server == server || m.ServerAddr == server {
			out = append(out, m.MountPoint)
		}
	}
	return out
}

func (h *host) checkNotResponding() module.CheckResult {
	v := newVerdict()
	for server, since := range netfs.Unanswered(h.events) {
		v.add(module.StatusFail, "server %s has not responded since %s (%s ago)%s", server, since.Format(time.RFC3339), ago(since), onMounts(h.mountsOf(server)))
	}
	counts := netfs.Outages(h.events)
	unanswered := netfs.Unanswered(h.events)
	for _, s := range sortedKeys(counts) {
		if _, still := unanswered[s]; !still {
			v.add(module.StatusWarn, "server %s stopped responding %d time(s) since boot and came back", s, counts[s])
		}
	}
	for mp, d := range h.sample {
		if t := d.Totals(); t.MajorTimeouts > 0 {
			v.add(module.StatusFail, "%s: %d major timeouts in %ds", mp, t.MajorTimeouts, h.sampleSecs)
		}
	}
	sort.Strings(v.notes)
	return h.klogUnread(v.result("nfs.not-responding", "every NFS server has answered since boot"))
}

func onMounts(mps []string) string {
	if len(mps) == 0 {
		return ""
	}
	return " (" + strings.Join(mps, ", ") + ")"
}

func (h *host) checkRetrans(pct float64) module.CheckResult {
	v := newVerdict()
	for _, m := range h.mounts {
		if m.Stats == nil {
			continue
		}
		if d := h.sample[m.Key()]; d != nil {
			if t := d.Totals(); t.Ops >= minOpsInSample && t.Transmissions > t.Ops && 100*float64(t.Retrans())/float64(t.Ops) > pct {
				v.add(module.StatusWarn, "%s: %d retransmissions for %d calls in the last %ds", m.Label(), t.Retrans(), t.Ops, h.sampleSecs)
				continue
			}
		}
		if t := m.Stats.Totals(); t.Ops >= minOpsForAverage && 100*float64(t.Retrans())/float64(t.Ops) > pct {
			v.add(module.StatusWarn, "%s: %.1f%% of calls retransmitted since it was mounted (%d of %d)", m.Label(), 100*float64(t.Retrans())/float64(t.Ops), t.Retrans(), t.Ops)
		}
	}
	return v.result("nfs.retrans", fmt.Sprintf("retransmissions under %.1f%% of calls", pct))
}

var latencyOps = []string{"READ", "WRITE", "COMMIT", "GETATTR", "LOOKUP", "ACCESS"}

func (h *host) checkLatency(warnMS float64) module.CheckResult {
	v := newVerdict()
	checked := false
	for _, m := range h.mounts {
		if m.Stats == nil {
			continue
		}
		d := h.sample[m.Key()]
		for _, op := range latencyOps {
			if d != nil {
				if o := d.Ops[op]; o.Ops >= minOpsInSample {
					checked = true
					if o.AvgRTT() > warnMS || o.AvgExecute() > 2*warnMS {
						v.add(module.StatusWarn, "%s %s: %.1f ms round trip, %.1f ms in total over the last %ds (%d calls)%s", m.Label(), op, o.AvgRTT(), o.AvgExecute(), h.sampleSecs, o.Ops, queueNote(o))
					}
					continue
				}
			}
			if o := m.Stats.Ops[op]; o.Ops >= minOpsForAverage {
				checked = true
				if o.AvgRTT() > warnMS {
					v.add(module.StatusWarn, "%s %s: %.1f ms round trip on average since it was mounted (%d calls)%s", m.Label(), op, o.AvgRTT(), o.Ops, queueNote(o))
				}
			}
		}
	}
	if !checked && len(v.notes) == 0 {
		return skip("nfs.latency", "too little NFS traffic to judge latency")
	}
	return v.result("nfs.latency", fmt.Sprintf("NFS round trips under %.0f ms", warnMS))
}

// queueNote points at the client when calls wait longer to be sent than
// they take on the wire.
func queueNote(o netfs.OpStat) string {
	if o.Ops > 0 && o.QueueMS > o.RTTMS && o.QueueMS > 0 {
		return "; calls wait longer to be sent than on the wire, so the client is the bottleneck (too few RPC slots; consider nconnect)"
	}
	return ""
}

func (h *host) checkBacklog() module.CheckResult {
	v := newVerdict()
	for _, m := range h.mounts {
		if d := h.sample[m.Key()]; d != nil && d.Xprt.Sends >= minOpsInSample {
			if b := float64(d.Xprt.BacklogSum) / float64(d.Xprt.Sends); b >= 1 {
				v.add(module.StatusWarn, "%s: on average %.1f requests waited for a transport slot in the last %ds", m.Label(), b, h.sampleSecs)
			}
		}
	}
	if h.sample == nil {
		return skip("nfs.backlog", "no counter sample (netfs_sample_s is 0)")
	}
	return v.result("nfs.backlog", "no NFS requests waiting for transport slots")
}

func (h *host) checkStale() module.CheckResult {
	v := newVerdict()
	n := 0
	var last netfs.Event
	for _, e := range h.events {
		if e.Kind == "stale" {
			n++
			last = e
		}
	}
	if n > 0 {
		v.add(module.StatusWarn, "%d stale file handle message(s) since boot, last %s ago: %s", n, ago(last.Time), last.Text)
	}
	return h.klogUnread(v.result("nfs.stale", "no stale file handles logged since boot"))
}

func (h *host) checkOptions() module.CheckResult {
	v := newVerdict()
	for _, m := range h.mounts {
		mp := m.Label()
		if m.Proto == "udp" {
			v.add(module.StatusFail, "%s uses UDP: on fast links fragment IDs wrap and data is corrupted silently; use proto=tcp", mp)
		}
		if m.Version == "2" {
			v.add(module.StatusFail, "%s uses NFSv2", mp)
		}
		if m.Version == "4.0" {
			v.add(module.StatusWarn, "%s uses NFSv4.0; 4.1 and later add sessions, which make retries and server reboots safe", mp)
		}
		if !m.Hard && !m.ReadOnly {
			v.add(module.StatusWarn, "%s is a soft read-write mount: a timeout returns an I/O error in the middle of writes, which applications rarely survive cleanly", mp)
		}
		for _, k := range []string{"rsize", "wsize"} {
			if n := m.IntOpt(k, 0); n > 0 && n < 65536 {
				v.add(module.StatusWarn, "%s %s=%d is small (under 64 KiB); the kernel default negotiates up to 1 MiB", mp, k, n)
			}
		}
		if _, ok := m.Opt("noac"); ok || m.Options["actimeo"] == "0" {
			v.add(module.StatusWarn, "%s turns attribute caching off (noac or actimeo=0): every access asks the server, which loads it heavily", mp)
		}
		if m.Options["lookupcache"] == "none" {
			v.add(module.StatusWarn, "%s has lookupcache=none: every path lookup goes to the server", mp)
		}
	}
	return v.result("nfs.mount-options", "NFS mount options are sound")
}

func (h *host) checkFstab() module.CheckResult {
	return fstabCheck("nfs.fstab", "NFS", h.mounts, h.fstab)
}

func fstabCheck(id, kind string, mounts []netfs.Mount, fstab []netfs.FstabEntry) module.CheckResult {
	v := newVerdict()
	mounted := map[string]bool{}
	for _, m := range mounts {
		if m.Namespace != "" {
			continue // mounted inside a container or service, not from fstab
		}
		mounted[m.MountPoint] = true
		if !m.InFstab && m.Volume == "" {
			v.add(module.StatusWarn, "%s (%s) is mounted but not in /etc/fstab, so it is gone after a reboot (unless a systemd unit or automounter mounts it)", m.MountPoint, m.Source)
		}
	}
	for _, e := range fstab {
		_, noauto := e.Options["noauto"]
		_, auto := e.Options["x-systemd.automount"]
		_, nofail := e.Options["nofail"]
		_, bg := e.Options["bg"]
		if !mounted[e.File] && !noauto && !auto {
			v.add(module.StatusWarn, "fstab lists %s on %s but it is not mounted", e.Spec, e.File)
		}
		if !noauto && !auto && !nofail && !bg {
			v.add(module.StatusWarn, "fstab mounts %s at boot without nofail, bg or x-systemd.automount: boot waits for the server each time it is down", e.File)
		}
	}
	return v.result(id, kind+" mounts and /etc/fstab agree")
}

func (h *host) checkLocking() module.CheckResult {
	v := newVerdict()
	statd := h.units["rpc-statd.service"]
	for _, m := range h.mounts {
		if !strings.HasPrefix(m.Version, "3") {
			continue
		}
		_, nolock := m.Opt("nolock")
		if nolock || m.Options["local_lock"] == "all" || m.Options["local_lock"] == "posix" {
			continue
		}
		if h.units == nil {
			return skip("nfs.locking", "systemd units not read, so rpc-statd's state is unknown")
		}
		if statd.active != "active" {
			v.add(module.StatusFail, "%s is NFSv3 with network locking but rpc-statd is %s: locks fail or hang", m.Label(), orUnknown(statd.active))
		}
	}
	return v.result("nfs.locking", "NFSv3 locking has its helpers (or no NFSv3 mounts)")
}

func orUnknown(s string) string {
	if s == "" {
		return "not found"
	}
	return s
}

func (h *host) checkReachable() module.CheckResult {
	if len(h.reach) == 0 {
		why := h.unavailable["reachability"]
		if why == "" {
			why = "netfs_probe_reachability is off"
		}
		return skip("nfs.server-reachable", why)
	}
	v := newVerdict()
	var ok []string
	for _, k := range sortedKeys(h.reach) {
		r := h.reach[k]
		addr := k
		if i := strings.LastIndex(k, ":"); i > 0 {
			addr = k[:i]
		}
		switch rv, probed := h.rpc[k]; {
		case !r.OK:
			v.add(module.StatusFail, "TCP connect to %s failed%s", k, onMounts(h.mountsOf(addr)))
		case probed && rv != "ok":
			v.add(module.StatusFail, "%s accepts connections but its NFS RPC NULL call got: %s%s", k, rv, onMounts(h.mountsOf(addr)))
		case probed:
			ok = append(ok, fmt.Sprintf("%s in %d ms (NFS answers RPC)", k, r.MS))
		default:
			ok = append(ok, fmt.Sprintf("%s in %d ms", k, r.MS))
		}
	}
	return v.result("nfs.server-reachable", "connected to "+strings.Join(ok, ", "))
}

// --- helpers ---

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func ago(t time.Time) string {
	d := now().Sub(t)
	if d < time.Hour {
		return d.Round(time.Second).String()
	}
	if d < 48*time.Hour {
		return strconv.Itoa(int(d.Hours())) + "h"
	}
	return strconv.Itoa(int(d.Hours()/24)) + "d"
}

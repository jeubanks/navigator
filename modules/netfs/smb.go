package netfs

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/netfs"
)

// SMB client and Samba server commands. Exported so fixtures can be keyed
// on them.
const (
	CmdCIFSDebug   = "cat /proc/fs/cifs/DebugData"
	CmdCIFSStats   = "cat /proc/fs/cifs/Stats"
	CmdSambaUnits  = "systemctl show -p Id -p LoadState -p ActiveState -p UnitFileState smb.service smbd.service nmb.service nmbd.service winbind.service 2>/dev/null; true"
	CmdTestparm    = "testparm -s --suppress-prompt"
	CmdSmbstatus   = "smbstatus -j"
	CmdWbinfoTrust = "wbinfo -t"
	// CmdADSTestjoin is net ads testjoin, bounded by adsTimeoutS:
	// bounded(adsTimeoutS, "net ads testjoin").
	CmdADSTestjoin = `sh -c 't=; command -v timeout >/dev/null 2>&1 && t="timeout -k 2 30"; exec $t net ads testjoin'`
	// CmdSambaSELinux reads the mode and the booleans that let smbd share
	// any directory.
	CmdSambaSELinux = "getenforce 2>/dev/null; getsebool samba_export_all_rw samba_export_all_ro 2>/dev/null; true"
)

// CmdFileModes prints "mode owner path" for local files, bounded by
// pathTimeoutS.
func CmdFileModes(paths []string) string {
	q := make([]string, len(paths))
	for i, p := range paths {
		q[i] = shellQuote(p)
	}
	return bounded(pathTimeoutS, "stat -c '%a %U %n' "+strings.Join(q, " "))
}

// smbClient is what was read about SMB mounts.
type smbClient struct {
	mounts   []netfs.Mount
	fstab    []netfs.FstabEntry
	servers  []netfs.CIFSServer // nil when DebugData was not readable
	stats    *netfs.CIFSStats
	credMode map[string]string // credentials file -> "mode owner"
	credHung bool              // stat of the credentials files timed out
	notRead  map[string]string
	network  []string // every network mount point, ignored ones included
}

func (h *host) readSMB(ctx context.Context, x exec, network []string) {
	c := &h.smb
	c.notRead = map[string]string{}
	c.network = network
	// DebugData shows its connections only to root on current kernels.
	if res, err := x.run(ctx, CmdCIFSDebug, x.sudo); err == nil && res.ExitCode == 0 {
		c.servers = netfs.ParseCIFSDebug(res.Stdout)
		if c.servers == nil && len(c.mounts) > 0 && !x.sudo {
			c.notRead["cifs sessions"] = "needs root: set vars.sudo or become_credentials"
		}
	}
	if out, err := x.out(ctx, CmdCIFSStats); err == nil {
		st := netfs.ParseCIFSStats(out)
		c.stats = &st
	}
	var creds []string
	for _, e := range c.fstab {
		if p := credFile(e); strings.HasPrefix(p, "/") && !underAny(p, network) {
			creds = append(creds, p)
		}
	}
	sort.Strings(creds)
	creds = compact(creds)
	if len(creds) > 0 {
		c.credMode = map[string]string{}
		c.statCreds(ctx, x, creds, false)
		// The usual place, /root, is closed to the login user: ask root
		// for what the user could not see.
		var missing []string
		for _, p := range creds {
			if _, ok := c.credMode[p]; !ok {
				missing = append(missing, p)
			}
		}
		if len(missing) > 0 && x.sudo {
			c.statCreds(ctx, x, missing, true)
		}
	}
}

func (c *smbClient) statCreds(ctx context.Context, x exec, paths []string, root bool) {
	res, err := x.run(ctx, CmdFileModes(paths), root)
	if err != nil {
		return
	}
	if timedOut(res.ExitCode) {
		c.credHung = true
	}
	for _, line := range strings.Split(strings.TrimSpace(res.Stdout), "\n") {
		f := strings.SplitN(line, " ", 3)
		if len(f) == 3 {
			c.credMode[f[2]] = f[0] + " " + f[1]
		}
	}
}

// credFile is an fstab entry's credentials file; mount.cifs also takes
// cred= for it.
func credFile(e netfs.FstabEntry) string {
	if p := e.Options["credentials"]; p != "" {
		return p
	}
	return e.Options["cred"]
}

func underAny(p string, mounts []string) bool {
	for _, mp := range mounts {
		if p == mp || strings.HasPrefix(p, strings.TrimSuffix(mp, "/")+"/") {
			return true
		}
	}
	return false
}

func compact(s []string) []string {
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}

// --- SMB client checks ---

func (h *host) smbChecks(vars map[string]any) []module.CheckResult {
	return []module.CheckResult{
		h.checkSMBMounts(),
		h.checkSMBDialect(),
		h.checkSMBSecurity(boolVar(vars, "smb_require_seal", false)),
		h.checkSMBReconnects(),
		fstabCheck("smb.fstab", "SMB", h.smb.mounts, h.smb.fstab),
		h.checkSMBReachable(),
	}
}

func (h *host) checkSMBMounts() module.CheckResult {
	var parts []string
	for _, m := range h.smb.mounts {
		parts = append(parts, fmt.Sprintf("%s (%s SMB %s)", m.MountPoint, m.Source, orUnknown(m.Version)))
	}
	v := newVerdict()
	for k, why := range h.smb.notRead {
		v.add(module.StatusSkip, "%s not read: %s", k, why)
	}
	msg := strings.Join(parts, ", ")
	if msg == "" {
		msg = "no SMB file system mounted (fstab lists some)"
	}
	r := v.result("smb.mounts", msg)
	if r.Status == module.StatusSkip {
		r.Status, r.Message = module.StatusPass, msg+"; "+r.Message
	}
	return r
}

func (h *host) checkSMBDialect() module.CheckResult {
	v := newVerdict()
	for _, m := range h.smb.mounts {
		switch {
		case m.Version == "1.0" || m.Type == "cifs" && m.Version == "":
			if m.Version == "1.0" {
				v.add(module.StatusFail, "%s uses SMB1 (vers=1.0): no encryption, weak signing, and the protocol behind WannaCry", m.MountPoint)
			}
		case m.Version == "2.0" || m.Version == "2.1":
			v.add(module.StatusWarn, "%s uses SMB %s; 3.x adds encryption and secure dialect negotiation", m.MountPoint, m.Version)
		}
	}
	for _, s := range h.smb.servers {
		if s.Dialect == "1.0" {
			v.add(module.StatusFail, "the connection to %s negotiated SMB1", s.Host)
		}
	}
	return v.result("smb.dialect", "SMB mounts use SMB 3")
}

func (h *host) checkSMBSecurity(requireSeal bool) module.CheckResult {
	v := newVerdict()
	for _, m := range h.smb.mounts {
		switch strings.ToLower(m.Sec) {
		case "ntlm", "lanman", "none":
			v.add(module.StatusFail, "%s authenticates with sec=%s", m.MountPoint, m.Sec)
		}
		if _, seal := m.Opt("seal"); requireSeal && !seal {
			v.add(module.StatusWarn, "%s is not encrypted (no seal) and smb_require_seal is set", m.MountPoint)
		}
	}
	for _, e := range h.smb.fstab {
		_, pw := e.Options["password"]
		_, pass := e.Options["pass"]
		if pw || pass {
			v.add(module.StatusFail, "fstab has the password for %s in plain text (anyone can read /etc/fstab); use credentials= with a 0600 file", e.File)
		}
		p := credFile(e)
		if !strings.HasPrefix(p, "/") {
			continue
		}
		mode, ok := h.smb.credMode[p]
		if !ok {
			// Not read: on a network mount (never opened), or not
			// visible to this user. Unchecked is not private.
			why := "nav could not read its mode; set vars.sudo or become_credentials"
			switch {
			case underAny(p, h.smb.network):
				why = "it is on a network mount, which nav never opens"
			case h.smb.credHung:
				why = fmt.Sprintf("stat did not answer within %ds (a symlink into a hung network mount?)", pathTimeoutS)
			}
			v.add(module.StatusWarn, "credentials file %s for %s not checked: %s", p, e.File, why)
			continue
		}
		perm, owner, _ := strings.Cut(mode, " ")
		if n, err := strconv.ParseUint(perm, 8, 32); err == nil && n&0o077 != 0 {
			v.add(module.StatusFail, "credentials file %s for %s is mode %s: other users can read the password (chmod 600)", p, e.File, perm)
		} else if owner != "root" {
			v.add(module.StatusWarn, "credentials file %s for %s is owned by %s, not root", p, e.File, owner)
		}
	}
	return v.result("smb.security", "SMB mounts authenticate safely and their credentials are private")
}

func (h *host) checkSMBReconnects() module.CheckResult {
	v := newVerdict()
	for _, s := range h.smb.servers {
		if s.TCPStatus != netfs.CIFSGood {
			v.add(module.StatusFail, "the connection to %s is %s", s.Host, netfs.CIFSStatusName(s.TCPStatus))
		}
		for _, ses := range s.Sessions {
			if ses.Status != netfs.CIFSGood {
				v.add(module.StatusFail, "a session with %s is %s", s.Host, netfs.CIFSStatusName(ses.Status))
			}
			for _, sh := range ses.Shares {
				if sh.Status != netfs.CIFSGood {
					v.add(module.StatusFail, "share %s is %s", sh.Path, netfs.CIFSStatusName(sh.Status))
				}
			}
		}
	}
	if st := h.smb.stats; st != nil && st.SessionReconnects+st.ShareReconnects > 0 {
		v.add(module.StatusWarn, "%d session and %d share reconnects since the cifs module loaded", st.SessionReconnects, st.ShareReconnects)
	}
	for _, e := range h.events {
		if e.Kind == "smb-not-responding" {
			v.add(module.StatusWarn, "%s did not respond %s ago: %s", e.Server, ago(e.Time), e.Text)
		}
	}
	dedupe(v)
	r := v.result("smb.reconnects", "SMB connections are up with no reconnects")
	if why, ok := h.unavailable["kernel log"]; ok && r.Status == module.StatusPass {
		// The cifs counters still count; only the log's messages are missing.
		r.Message += " (kernel log not read: " + why + ")"
	}
	return r
}

func (h *host) checkSMBReachable() module.CheckResult {
	if len(h.reach) == 0 {
		why := h.unavailable["reachability"]
		if why == "" {
			why = "netfs_probe_reachability is off"
		}
		return skip("smb.server-reachable", why)
	}
	v := newVerdict()
	var ok []string
	for _, m := range h.smb.mounts {
		key := m.Address() + ":" + strconv.Itoa(m.Port())
		r, found := h.reach[key]
		switch {
		case !found:
		case !r.OK:
			v.add(module.StatusFail, "TCP connect to %s failed (%s)", key, m.MountPoint)
		default:
			ok = append(ok, fmt.Sprintf("%s in %d ms", key, r.MS))
		}
	}
	dedupe(v)
	return v.result("smb.server-reachable", "connected to "+strings.Join(compact(ok), ", "))
}

// --- Samba server ---

type samba struct {
	present  bool
	units    map[string]unit
	conf     netfs.SmbConf
	warnings []string // testparm's own
	errors   []string
	sessions []netfs.SmbSession
	trust    string // wbinfo -t result: ok, failed, or ""
	join     string // net ads testjoin: ok, failed, timeout, or ""
	paths    map[string]pathInfo
	space    map[string]dfUse
	selinux  string
	booleans map[string]bool
	notRead  map[string]string
}

func (s *samba) unit(names ...string) unit {
	for _, n := range names {
		if u, ok := s.units[n]; ok && u.found() {
			return u
		}
	}
	return unit{}
}

func (u unit) found() bool { return u.load != "" && u.load != "not-found" }

func gatherSamba(ctx context.Context, x exec, network []string) *samba {
	s := &samba{paths: map[string]pathInfo{}, space: map[string]dfUse{}, notRead: map[string]string{}}
	if out, err := x.out(ctx, CmdSambaUnits); err == nil {
		s.units = parseUnits(out)
	}
	smbd := s.unit("smb.service", "smbd.service")
	if !smbd.found() || smbd.active != "active" && smbd.file != "enabled" {
		return s
	}
	s.present = true
	res, err := x.run(ctx, CmdTestparm, false)
	if err == nil && res.ExitCode != 0 && x.sudo {
		res, err = x.run(ctx, CmdTestparm, true)
	}
	if err != nil || res.ExitCode != 0 && res.Stdout == "" {
		s.notRead["smb.conf"] = "testparm failed: " + firstLine(res.Stderr)
		return s
	}
	s.conf = netfs.ParseTestparm(res.Stdout)
	for _, line := range strings.Split(res.Stderr, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "ERROR"):
			s.errors = append(s.errors, line)
		case strings.HasPrefix(line, "WARNING"):
			s.warnings = append(s.warnings, line)
		}
	}
	if smbd.active == "active" {
		if r, err := x.run(ctx, CmdSmbstatus, x.sudo); err == nil && r.ExitCode == 0 {
			if ss, err := netfs.ParseSmbstatus(r.Stdout); err == nil {
				s.sessions = ss
			}
		} else {
			s.notRead["sessions"] = rootNote(x)
		}
	}
	if strings.EqualFold(s.conf.Global("security"), "ads") {
		if r, err := x.run(ctx, CmdWbinfoTrust, false); err == nil {
			s.trust = map[bool]string{true: "ok", false: "failed: " + firstLine(r.Stdout+r.Stderr)}[r.ExitCode == 0]
		}
		if r, err := x.run(ctx, CmdADSTestjoin, x.sudo); err == nil {
			s.join = map[bool]string{true: "ok", false: "failed: " + firstLine(r.Stdout+r.Stderr)}[r.ExitCode == 0]
			if timedOut(r.ExitCode) {
				s.join = "timeout"
			}
		}
	}
	if out, err := x.out(ctx, CmdSambaSELinux); err == nil {
		s.selinux, s.booleans = parseSELinux(out)
	}
	var paths []string
	for _, name := range s.conf.Shares() {
		p := s.conf.Share(name)["path"]
		if strings.HasPrefix(p, "/") && !strings.Contains(p, "%") && !underAny(p, network) {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	paths = compact(paths)
	if len(paths) > 0 {
		readLocalPaths(ctx, x, paths, s.paths, s.space, s.notRead)
	}
	return s
}

// readLocalPaths fills existence, SELinux labels and space for local
// paths. A path or df that did not answer in time is noted in notRead
// and left unjudged.
func readLocalPaths(ctx context.Context, x exec, paths []string, info map[string]pathInfo, space map[string]dfUse, notRead map[string]string) {
	if out, err := x.out(ctx, CmdExportPaths(paths)); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			f := strings.SplitN(line, " ", 3)
			switch {
			case len(f) != 3:
			case f[0] == "timeout":
				notRead["path "+f[2]] = fmt.Sprintf("no answer within %ds (a symlink into a hung network mount?)", pathTimeoutS)
			default:
				info[f[2]] = pathInfo{exists: f[0] == "dir", label: f[1]}
			}
		}
	}
	var have []string
	for _, p := range paths {
		if info[p].exists {
			have = append(have, p)
		}
	}
	if len(have) == 0 {
		return
	}
	res, err := x.run(ctx, CmdExportDf(have), false)
	switch {
	case err != nil:
		return
	case timedOut(res.ExitCode):
		notRead["space"] = fmt.Sprintf("df did not finish within %ds", pathTimeoutS)
		return
	case res.ExitCode != 0:
		return
	}
	lines := strings.Split(strings.TrimSpace(res.Stdout), "\n")
	if len(lines) != len(have)+1 {
		return
	}
	for i, p := range have {
		f := strings.Fields(lines[i+1])
		if len(f) >= 6 {
			used, avail := atoi64(f[2]), atoi64(f[3])
			u := dfUse{mount: f[len(f)-1]}
			if used+avail > 0 {
				u.usedPct = 100 * float64(used) / float64(used+avail)
			}
			space[p] = u
		}
	}
}

func (s *samba) checks(vars map[string]any, h *host) []module.CheckResult {
	return []module.CheckResult{
		s.checkRunning(),
		s.checkConfig(),
		s.checkShares(),
		s.checkEncryption(stringsVar(vars, "samba_require_encrypt_shares")),
		s.checkDomain(h),
		s.checkFirewall(h.server),
		s.checkSpace(h.fsWarn, h.fsFail),
	}
}

func (s *samba) checkRunning() module.CheckResult {
	v := newVerdict()
	smbd := s.unit("smb.service", "smbd.service")
	if smbd.active != "active" {
		v.add(module.StatusFail, "Samba is enabled but smbd is %s", orUnknown(smbd.active))
	}
	if s.conf != nil && strings.EqualFold(s.conf.Global("security"), "ads") {
		if w := s.unit("winbind.service"); w.active != "active" {
			v.add(module.StatusFail, "this is an AD domain member but winbind is %s", orUnknown(w.active))
		}
	}
	for k, why := range s.notRead {
		v.add(module.StatusSkip, "%s not read: %s", k, why)
	}
	sort.Strings(v.notes)
	msg := fmt.Sprintf("smbd is %s, %s", smbd.active, plural(len(s.sessions), "session"))
	r := v.result("samba.running", msg)
	if r.Status == module.StatusSkip {
		r.Status, r.Message = module.StatusPass, msg+"; "+r.Message
	}
	return r
}

// protocolRank orders Samba protocol names.
func protocolRank(p string) int {
	p = strings.ToUpper(p)
	switch {
	case p == "CORE" || p == "COREPLUS" || strings.HasPrefix(p, "LANMAN") || p == "NT1":
		return 1
	case strings.HasPrefix(p, "SMB2"):
		return 2
	case strings.HasPrefix(p, "SMB3"):
		return 3
	}
	return 0
}

func (s *samba) checkConfig() module.CheckResult {
	if s.conf == nil {
		return skip("samba.config", "smb.conf not read")
	}
	v := newVerdict()
	for _, e := range s.errors {
		v.add(module.StatusFail, "testparm: %s", e)
	}
	for _, w := range s.warnings {
		v.add(module.StatusWarn, "testparm: %s", w)
	}
	for _, k := range []string{"server min protocol", "min protocol"} {
		if p := s.conf.Global(k); p != "" && protocolRank(p) == 1 {
			v.add(module.StatusFail, "%s = %s allows SMB1", k, p)
		}
	}
	if a := strings.ToLower(s.conf.Global("ntlm auth")); a == "yes" || a == "ntlmv1-permitted" {
		v.add(module.StatusWarn, "ntlm auth = %s allows NTLMv1, which is crackable", a)
	}
	return v.result("samba.config", "smb.conf has no errors and no weak protocol settings")
}

func (s *samba) checkShares() module.CheckResult {
	if s.conf == nil {
		return skip("samba.shares", "smb.conf not read")
	}
	v := newVerdict()
	guestMap := strings.ToLower(s.conf.Global("map to guest"))
	exportAll := s.booleans["samba_export_all_rw"] || s.booleans["samba_export_all_ro"]
	shares := s.conf.Shares()
	sort.Strings(shares)
	for _, name := range shares {
		p := s.conf.Share(name) // with what [global] sets for every share
		path := p["path"]
		// Samba's default is read only = yes; testparm prints it only when changed.
		writable := strings.EqualFold(p["read only"], "no") || netfs.Yes(p["writable"]) || netfs.Yes(p["writeable"])
		if netfs.Yes(p["guest ok"]) || netfs.Yes(p["public"]) {
			if writable {
				v.add(module.StatusFail, "[%s] is writable by guests", name)
			} else if guestMap == "bad user" {
				v.add(module.StatusWarn, "[%s] is open to guests, and map to guest = bad user lets any mistyped user in as guest", name)
			}
		}
		if strings.EqualFold(p["force user"], "root") {
			v.add(module.StatusWarn, "[%s] has force user = root: every client acts as root on %s", name, path)
		}
		if name == "homes" || path == "" {
			continue
		}
		info, ok := s.paths[path]
		if ok && !info.exists {
			v.add(module.StatusFail, "[%s] path %s does not exist", name, path)
		}
		if ok && info.exists && !exportAll && info.label != "" && info.label != "?" && !strings.Contains(info.label, "samba_share_t") && !strings.Contains(info.label, "public_content") && s.enforcing() {
			v.add(module.StatusWarn, "[%s] path %s is labelled %s: with SELinux enforcing, smbd cannot read it (chcon -t samba_share_t, or semanage fcontext)", name, path, info.label)
		}
	}
	return v.result("samba.shares", fmt.Sprintf("%d shares, none open to guests for writing", len(shares)))
}

func (s *samba) enforcing() bool { return s.selinux == "Enforcing" }

func (s *samba) checkEncryption(required []string) module.CheckResult {
	v := newVerdict()
	global := strings.ToLower(firstNonEmpty(s.conf.Global("server smb encrypt"), s.conf.Global("smb encrypt")))
	for _, name := range required {
		p := s.conf[strings.ToLower(name)]
		if p == nil {
			v.add(module.StatusWarn, "samba_require_encrypt_shares names [%s], which does not exist", name)
			continue
		}
		enc := strings.ToLower(firstNonEmpty(p["server smb encrypt"], p["smb encrypt"], global))
		if enc != "required" && enc != "mandatory" {
			v.add(module.StatusWarn, "[%s] must be encrypted but smb encrypt is %s", name, orUnknown(enc))
		}
	}
	for _, ss := range s.sessions {
		if protocolRank(ss.Dialect) == 1 {
			v.add(module.StatusWarn, "%s from %s is connected over SMB1 (%s)", ss.User, ss.Machine, ss.Dialect)
		}
	}
	return v.result("samba.encryption", "no SMB1 sessions, and required shares are encrypted")
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func (s *samba) checkDomain(h *host) module.CheckResult {
	if s.conf == nil || !strings.EqualFold(s.conf.Global("security"), "ads") {
		return skip("samba.domain", "not an AD domain member")
	}
	v := newVerdict()
	if strings.HasPrefix(s.trust, "failed") {
		v.add(module.StatusFail, "the trust with the domain controller failed (wbinfo -t): %s", strings.TrimPrefix(s.trust, "failed: "))
	}
	if strings.HasPrefix(s.join, "failed") {
		v.add(module.StatusFail, "net ads testjoin failed: %s", strings.TrimPrefix(s.join, "failed: "))
	}
	if s.join == "timeout" {
		v.add(module.StatusWarn, "net ads testjoin did not answer within %ds: the domain controller may be unreachable", adsTimeoutS)
	}
	if h.identity().ntpSynced == "no" {
		v.add(module.StatusWarn, "the clock is not NTP-synchronized; Kerberos fails beyond 5 minutes of skew")
	}
	return v.result("samba.domain", "joined to "+s.conf.Global("realm")+" and the trust holds")
}

func (s *samba) checkFirewall(srv *server) module.CheckResult {
	if srv == nil || srv.firewall == "" {
		return skip("samba.firewall", "no active firewalld or ufw")
	}
	if srv.notRead["firewall"] != "" || srv.zones == nil && srv.firewall == "firewalld" {
		return skip("samba.firewall", "firewall rules not read")
	}
	v := newVerdict()
	if srv.firewall == "firewalld" {
		allowed := false
		for _, z := range srv.zones {
			if z.active && !z.containerOnly() && z.allows("samba", "445/tcp") {
				allowed = true
			}
		}
		if !allowed {
			v.add(module.StatusFail, "firewalld is active and no zone that carries clients allows samba (445/tcp)")
		}
	}
	if srv.firewall == "ufw" && !ufwAllows(srv.ufwStatus, 445, "Samba", "CIFS") {
		v.add(module.StatusFail, "ufw is active and does not allow 445/tcp (ufw allow Samba)")
	}
	return v.result("samba.firewall", srv.firewall+" allows SMB")
}

func (s *samba) checkSpace(warn, fail float64) module.CheckResult {
	if len(s.space) == 0 {
		return skip("samba.share-space", "no local share paths read")
	}
	v := newVerdict()
	for _, p := range sortedKeys(s.space) {
		u := s.space[p]
		switch {
		case u.usedPct >= fail:
			v.add(module.StatusFail, "share path %s (on %s) is %.0f%% full", p, u.mount, u.usedPct)
		case u.usedPct >= warn:
			v.add(module.StatusWarn, "share path %s (on %s) is %.0f%% full", p, u.mount, u.usedPct)
		}
	}
	return v.result("samba.share-space", "share file systems have room")
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.Itoa(n) + " " + word + "s"
}

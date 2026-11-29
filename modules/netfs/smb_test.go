package netfs

import (
	"context"
	osexec "os/exec"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/pkg/module"
	pkg "github.com/jeubanks/navigator/pkg/netfs"
)

func TestNavdevSMB(t *testing.T) {
	got, _ := runChecks(t, "navdev-server", map[string]any{"sudo": true})
	expect(t, got, map[string]module.Status{
		"smb.mounts": module.StatusPass, "smb.dialect": module.StatusPass, "smb.security": module.StatusPass,
		"smb.reconnects": module.StatusPass, "smb.fstab": module.StatusWarn, "smb.server-reachable": module.StatusPass,
		"samba.running": module.StatusPass, "samba.config": module.StatusPass, "samba.shares": module.StatusPass,
		"samba.encryption": module.StatusPass, "samba.domain": module.StatusSkip, "samba.firewall": module.StatusPass,
		"samba.share-space": module.StatusPass,
	})
	if m := got["smb.mounts"].Message; !strings.Contains(m, "/mnt/smb-navtest (//127.0.0.1/navtest SMB 3.1.1)") {
		t.Errorf("smb.mounts: %s", m)
	}
}

func TestSMBClientProblems(t *testing.T) {
	mi := "40 25 0:50 / /mnt/old rw - cifs //fs1/old rw,vers=1.0,sec=ntlm,addr=10.0.0.9\n" +
		"41 25 0:51 / /mnt/mid rw - smb3 //fs2/mid rw,vers=2.1,sec=ntlmssp,addr=10.0.0.10\n"
	h := &host{unavailable: map[string]string{}}
	h.smb.mounts = pkg.ParseMountinfo(mi)
	h.smb.fstab = pkg.ParseFstab("//fs1/old /mnt/old cifs username=a,password=hunter2 0 0\n//fs2/mid /mnt/mid smb3 credentials=/etc/smb-mid,nofail 0 0\n")
	h.smb.credMode = map[string]string{"/etc/smb-mid": "644 root"}
	h.smb.servers = pkg.ParseCIFSDebug(`Servers: 
1) ConnectionId: 0x1 Hostname: fs2 
Number of credits: 1 Dialect 0x210
TCP status: 3 Instance: 1
	Sessions: 
	1) Address: 10.0.0.10 Uses: 1 Capability: 0x30006f	Session Status: 3 
	Security type: RawNTLMSSP  SessionId: 0x1
	Shares: 
	1) \\fs2\mid Mounts: 1 DevInfo: 0x20 Attributes: 0x1006f
	PathComponentMax: 255 Status: 3 type: DISK Serial Number: 0x1
`)
	st := pkg.ParseCIFSStats("2 session 1 share reconnects\n1) \\\\fs2\\mid\nSMBs: 3\nReads: 4 total 2 failed\n")
	h.smb.stats = &st
	d := h.checkSMBDialect()
	if d.Status != module.StatusFail || !strings.Contains(d.Message, "/mnt/old uses SMB1") || !strings.Contains(d.Message, "/mnt/mid uses SMB 2.1") {
		t.Errorf("dialect: %s", d.Message)
	}
	s := h.checkSMBSecurity(true)
	for _, want := range []string{"/mnt/old authenticates with sec=ntlm", "password for /mnt/old in plain text", "/etc/smb-mid for /mnt/mid is mode 644", "/mnt/mid is not encrypted"} {
		if !strings.Contains(s.Message, want) {
			t.Errorf("security lacks %q: %s", want, s.Message)
		}
	}
	r := h.checkSMBReconnects()
	for _, want := range []string{"connection to fs2 is needs reconnect", `share \\fs2\mid is needs reconnect`, "2 session and 1 share reconnects"} {
		if r.Status != module.StatusFail || !strings.Contains(r.Message, want) {
			t.Errorf("reconnects lacks %q: %s", want, r.Message)
		}
	}
}

func TestSambaProblems(t *testing.T) {
	conf := pkg.ParseTestparm(`[global]
	server min protocol = NT1
	ntlm auth = yes
	map to guest = Bad User
	security = ADS
	realm = CORP.EXAMPLE
[open]
	path = /srv/open
	guest ok = Yes
	read only = No
[pub]
	path = /srv/pub
	guest ok = Yes
[gone]
	path = /srv/gone
	force user = root
[label]
	path = /srv/label
`)
	s := &samba{
		present: true, conf: conf, selinux: "Enforcing", booleans: map[string]bool{},
		units:    map[string]unit{"smb.service": {load: "loaded", active: "active"}, "winbind.service": {load: "loaded", active: "failed"}},
		errors:   []string{"ERROR: the 'unix password sync' option needs root"},
		paths:    map[string]pathInfo{"/srv/open": {exists: true, label: "system_u:object_r:samba_share_t:s0"}, "/srv/gone": {}, "/srv/label": {exists: true, label: "unconfined_u:object_r:var_t:s0"}, "/srv/pub": {exists: true, label: "x:samba_share_t:s0"}},
		sessions: []pkg.SmbSession{{User: "old", Machine: "xp", Dialect: "NT1"}},
		trust:    "failed: checking the trust secret for domain CORP via RPC calls failed",
	}
	h := &host{server: &server{identity: identity{ntpSynced: "no"}}}
	if r := s.checkRunning(); r.Status != module.StatusFail || !strings.Contains(r.Message, "winbind is failed") {
		t.Errorf("running: %s", r.Message)
	}
	c := s.checkConfig()
	for _, want := range []string{"server min protocol = NT1 allows SMB1", "ntlm auth = yes", "testparm: ERROR"} {
		if c.Status != module.StatusFail || !strings.Contains(c.Message, want) {
			t.Errorf("config lacks %q: %s", want, c.Message)
		}
	}
	sh := s.checkShares()
	for _, want := range []string{"[open] is writable by guests", "[pub] is open to guests, and map to guest = bad user", "[gone] has force user = root", "[gone] path /srv/gone does not exist", "[label] path /srv/label is labelled"} {
		if !strings.Contains(sh.Message, want) {
			t.Errorf("shares lacks %q: %s", want, sh.Message)
		}
	}
	if e := s.checkEncryption([]string{"open"}); e.Status != module.StatusWarn || !strings.Contains(e.Message, "[open] must be encrypted") || !strings.Contains(e.Message, "old from xp is connected over SMB1") {
		t.Errorf("encryption: %s", e.Message)
	}
	if d := s.checkDomain(h); d.Status != module.StatusFail || !strings.Contains(d.Message, "trust with the domain controller failed") || !strings.Contains(d.Message, "not NTP-synchronized") {
		t.Errorf("domain: %s", d.Message)
	}
	fw := s.checkFirewall(&server{firewall: "firewalld", zones: parseZones("public (active)\n  interfaces: ens18\n  services: ssh nfs\n")})
	if fw.Status != module.StatusFail {
		t.Errorf("firewall: %s", fw.Message)
	}
	s.trust, s.join = "ok", "timeout"
	if d := s.checkDomain(h); d.Status != module.StatusWarn || !strings.Contains(d.Message, "net ads testjoin did not answer within 30s") {
		t.Errorf("domain with a testjoin that timed out: %s", d.Message)
	}
}

// Share settings in [global] apply to every share that does not set its
// own: testparm prints them only under [global].
func TestSambaGlobalDefaults(t *testing.T) {
	conf := pkg.ParseTestparm("[global]\n\tread only = No\n\tguest ok = Yes\n[open]\n\tpath = /srv/open\n[closed]\n\tpath = /srv/closed\n\twriteable = No\n\tpublic = No\n")
	s := &samba{present: true, conf: conf, paths: map[string]pathInfo{}}
	r := s.checkShares()
	if r.Status != module.StatusFail || !strings.Contains(r.Message, "[open] is writable by guests") || strings.Contains(r.Message, "[closed]") {
		t.Errorf("shares: %s", r.Message)
	}
	h := &host{server: &server{samba: s}}
	out := []module.CheckResult{{ID: "samba.running"}}
	h.attachJoin(out, module.CheckResult{})
	d, ok := joinOf(out)
	if !ok || d.Shares["open"].ReadOnly || !d.Shares["closed"].ReadOnly {
		t.Errorf("join shares = %+v", d)
	}
}

// The path commands run under timeout when the host has it; a path that
// did not answer is noted, not called missing.
func TestBoundedPathCommands(t *testing.T) {
	if want := bounded(adsTimeoutS, "net ads testjoin"); CmdADSTestjoin != want {
		t.Errorf("CmdADSTestjoin = %s, want %s", CmdADSTestjoin, want)
	}
	dir := t.TempDir()
	missing := dir + "/it's gone"
	if sh, err := osexec.LookPath("sh"); err == nil {
		for _, cmd := range []string{CmdExportPaths([]string{dir, missing}), CmdExportDf([]string{dir}), CmdFileModes([]string{dir})} {
			if out, err := osexec.Command(sh, "-n", "-c", cmd).CombinedOutput(); err != nil {
				t.Errorf("syntax of %q: %v %s", cmd, err, out)
			}
		}
		out, err := osexec.Command(sh, "-c", CmdExportPaths([]string{dir, missing})).Output()
		if err != nil || !strings.Contains(string(out), "dir ") || !strings.Contains(string(out), "missing - "+missing) {
			t.Errorf("export paths = %q (%v)", out, err)
		}
	}
	rec := &recording{Commands: map[string]recorded{
		CmdExportPaths([]string{"/srv/a", "/srv/link"}): {Stdout: "dir x:samba_share_t:s0 /srv/a\ntimeout - /srv/link\n"},
		CmdExportDf([]string{"/srv/a"}):                 {Exit: 124},
	}}
	info, space, notRead := map[string]pathInfo{}, map[string]dfUse{}, map[string]string{}
	readLocalPaths(context.Background(), exec{tr: &replay{rec: rec}}, []string{"/srv/a", "/srv/link"}, info, space, notRead)
	if _, judged := info["/srv/link"]; judged || !info["/srv/a"].exists {
		t.Errorf("info = %+v", info)
	}
	if !strings.Contains(notRead["path /srv/link"], "no answer within 10s") || !strings.Contains(notRead["space"], "df did not finish") || len(space) != 0 {
		t.Errorf("not read = %v, space = %v", notRead, space)
	}
}

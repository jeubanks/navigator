package netfs

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jeubanks/navigator/pkg/collector/protocol"
	"github.com/jeubanks/navigator/pkg/module"
	pkg "github.com/jeubanks/navigator/pkg/netfs"
)

func withNow(t *testing.T, at time.Time) {
	t.Helper()
	old := now
	now = func() time.Time { return at }
	t.Cleanup(func() { now = old })
}

func runChecks(t *testing.T, name string, vars map[string]any) (map[string]module.CheckResult, *replay) {
	t.Helper()
	rec := loadRecording(t, name)
	withNow(t, rec.RecordedAt)
	tr := &replay{rec: rec}
	rs, err := New().Check(context.Background(), newEnv(tr, vars))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]module.CheckResult{}
	for _, r := range rs {
		out[r.ID] = r
	}
	return out, tr
}

func expect(t *testing.T, got map[string]module.CheckResult, want map[string]module.Status) {
	t.Helper()
	for id, st := range want {
		if got[id].Status != st {
			t.Errorf("%s = %s (%s), want %s", id, got[id].Status, got[id].Message, st)
		}
	}
}

func TestNavdevHealthy(t *testing.T) {
	got, _ := runChecks(t, "navdev-server", map[string]any{"sudo": true})
	expect(t, got, map[string]module.Status{
		// The server was stopped for a test earlier in this boot.
		"nfs.mounts": module.StatusPass, "nfs.not-responding": module.StatusWarn, "nfs.retrans": module.StatusPass,
		"nfs.latency": module.StatusPass, "nfs.backlog": module.StatusPass, "nfs.stale": module.StatusPass,
		"nfs.mount-options": module.StatusPass, "nfs.fstab": module.StatusWarn, "nfs.locking": module.StatusPass,
		"nfs.server-reachable": module.StatusPass,
	})
	if len(got) != 33 {
		t.Errorf("%d checks", len(got))
	}
	if !strings.Contains(got["nfs.fstab"].Message, "/mnt/nfs-navtest") {
		t.Errorf("fstab: %s", got["nfs.fstab"].Message)
	}
}

func TestNavdevServerDown(t *testing.T) {
	got, _ := runChecks(t, "navdev-server-down", nil)
	expect(t, got, map[string]module.Status{"nfs.not-responding": module.StatusFail, "nfs.server-reachable": module.StatusFail})
	if m := got["nfs.not-responding"].Message; !strings.Contains(m, "server 127.0.0.1 has not responded since") || !strings.Contains(m, "/mnt/nfs-navtest") {
		t.Errorf("not-responding: %s", m)
	}
}

func TestNavdevRecovered(t *testing.T) {
	got, _ := runChecks(t, "navdev-recovered", nil)
	expect(t, got, map[string]module.Status{"nfs.not-responding": module.StatusWarn, "nfs.server-reachable": module.StatusPass})
	if m := got["nfs.not-responding"].Message; !strings.Contains(m, "time(s) since boot and came back") {
		t.Errorf("not-responding: %s", m)
	}
}

// TestNeverTouchesNetworkMounts is the hung-mount rule: no command the
// module runs may name a network mount point or use a tool that opens
// paths.
func TestNeverTouchesNetworkMounts(t *testing.T) {
	// Tools that walk every mount, or a tree, are never used; df only with
	// -l. Tools given explicit paths (stat, ls, [ -d ]) are covered by the
	// mount point check below.
	opens := regexp.MustCompile(`(^|[;&|(\s])(du|find|touch|cd|realpath|readlink|mountpoint|findmnt)(\s|$)|(^|[;&|(\s])df(\s+-[A-Za-z0-9]+)*\s*($|[;&|])`)
	for _, name := range []string{"navdev-server", "navdev-server-bad", "navdev-server-down", "navdev-recovered"} {
		rec := loadRecording(t, name)
		var points []string
		for _, m := range pkg.ParseMountinfo(rec.Commands[CmdMountinfo].Stdout) {
			points = append(points, m.MountPoint)
		}
		if len(points) == 0 {
			t.Fatalf("%s has no network mounts", name)
		}
		_, tr := runChecks(t, name, map[string]any{"sudo": true})
		f, err := New().Collect(context.Background(), newEnv(tr, nil))
		if err != nil || f == nil {
			t.Fatal(err)
		}
		for _, c := range tr.calls {
			for _, p := range points {
				if strings.Contains(c, p) {
					t.Errorf("%s: command names network mount %s: %q", name, p, c)
				}
			}
			if opens.MatchString(c) || strings.Contains(c, "df ") && !strings.Contains(c, " -l") {
				t.Errorf("%s: command uses a path-opening tool: %q", name, c)
			}
		}
	}
}

func TestCollectNavdev(t *testing.T) {
	rec := loadRecording(t, "navdev-recovered")
	f, err := New().Collect(context.Background(), newEnv(&replay{rec: rec}, map[string]any{"sudo": true}))
	if err != nil {
		t.Fatal(err)
	}
	ms := f.Data["nfs_mounts"].([]any)
	m := ms[0].(map[string]any)
	if m["mountpoint"] != "/mnt/nfs-navtest" || m["version"] != "4.2" || m["hard"] != true || m["server"] != "127.0.0.1" {
		t.Errorf("mount = %v", m)
	}
	if st, ok := m["stats"].(map[string]any); !ok || st["xprt"] == nil {
		t.Errorf("no stats: %v", m["stats"])
	}
	if ev, ok := f.Data["kernel_events"].([]any); !ok || len(ev) == 0 {
		t.Errorf("events = %v", f.Data["kernel_events"])
	}
	if svc := f.Data["services"].(map[string]any); svc["rpc-statd.service"] != "active" {
		t.Errorf("services = %v", svc)
	}
}

func TestOptionsAndFstabChecks(t *testing.T) {
	mi := "36 25 0:40 / /data rw - nfs nas:/vol/data rw,vers=3,proto=udp,soft,rsize=32768,wsize=32768,noac,addr=10.1.1.5\n" +
		"37 25 0:41 / /logs rw - nfs4 nas:/logs ro,vers=4.0,soft,addr=10.1.1.5\n"
	h := &host{mounts: pkg.ParseMountinfo(mi), units: map[string]unit{"rpc-statd.service": {load: "loaded", active: "inactive"}}, unavailable: map[string]string{}}
	h.fstab = pkg.ParseFstab("nas:/vol/data /data nfs defaults 0 0\nnas:/old /old nfs defaults,nofail 0 0\n")
	h.mounts[0].InFstab = true
	r := h.checkOptions()
	for _, want := range []string{"/data uses UDP", "/data is a soft read-write mount", "rsize=32768", "turns attribute caching off", "/logs uses NFSv4.0"} {
		if !strings.Contains(r.Message, want) {
			t.Errorf("options lacks %q: %s", want, r.Message)
		}
	}
	if strings.Contains(r.Message, "/logs is a soft") {
		t.Errorf("read-only soft mounts are fine: %s", r.Message)
	}
	if r.Status != module.StatusFail {
		t.Errorf("options status %s", r.Status)
	}
	f := h.checkFstab()
	for _, want := range []string{"/logs (nas:/logs) is mounted but not in /etc/fstab", "fstab lists nas:/old on /old but it is not mounted", "mounts /data at boot without nofail"} {
		if !strings.Contains(f.Message, want) {
			t.Errorf("fstab lacks %q: %s", want, f.Message)
		}
	}
	if l := h.checkLocking(); l.Status != module.StatusFail || !strings.Contains(l.Message, "rpc-statd is inactive") {
		t.Errorf("locking: %s %s", l.Status, l.Message)
	}
	// Units not read (nil) is not rpc-statd missing.
	h.units = nil
	if l := h.checkLocking(); l.Status != module.StatusSkip {
		t.Errorf("locking without units: %s %s", l.Status, l.Message)
	}
}

// A host whose only NFS mounts are in a container still reads the client
// units, so locking and Kerberos are judged on what runs.
func TestNamespaceOnlyClientReadsUnits(t *testing.T) {
	rec := loadRecording(t, "navdev-server")
	tr := &replay{rec: rec}
	h := &host{unavailable: map[string]string{}}
	h.addNamespaces(protocol.MountsResult{Namespaces: []protocol.MountNS{
		{PIDs: []int{900}, Cgroup: "/system.slice/docker-015d74948fe0aaaa.scope", Mountinfo: "60 50 0:99 / /data rw - nfs nas:/data rw,vers=3,addr=10.1.1.5\n"},
	}})
	if l := h.checkLocking(); l.Status != module.StatusSkip {
		t.Errorf("locking before units are read: %s %s", l.Status, l.Message)
	}
	h.readUnits(context.Background(), exec{tr: tr})
	if l := h.checkLocking(); l.Status != module.StatusPass {
		t.Errorf("locking with rpc-statd active: %s %s", l.Status, l.Message)
	}
}

func TestSampleChecks(t *testing.T) {
	h := &host{
		mounts:     pkg.ParseMountinfo("36 25 0:40 / /data rw - nfs4 nas:/data rw,vers=4.2,hard,addr=10.1.1.5\n"),
		sampleSecs: 5, unavailable: map[string]string{},
	}
	h.mounts[0].Stats = &pkg.MountStats{Ops: map[string]pkg.OpStat{}}
	h.sample = map[string]*pkg.MountStats{"/data": {
		Xprt: pkg.Xprt{Sends: 100, BacklogSum: 250},
		Ops: map[string]pkg.OpStat{
			"READ":    {Ops: 50, Transmissions: 60, RTTMS: 2500, ExecuteMS: 3000, QueueMS: 4000},
			"GETATTR": {Ops: 40, Transmissions: 40, RTTMS: 40, ExecuteMS: 60, MajorTimeouts: 1},
		},
	}}
	if r := h.checkRetrans(1); r.Status != module.StatusWarn || !strings.Contains(r.Message, "10 retransmissions for 90 calls") {
		t.Errorf("retrans: %s", r.Message)
	}
	if r := h.checkLatency(20); r.Status != module.StatusWarn || !strings.Contains(r.Message, "/data READ: 50.0 ms") || !strings.Contains(r.Message, "client is the bottleneck") || strings.Contains(r.Message, "GETATTR") {
		t.Errorf("latency: %s", r.Message)
	}
	if r := h.checkBacklog(); r.Status != module.StatusWarn || !strings.Contains(r.Message, "2.5 requests waited") {
		t.Errorf("backlog: %s", r.Message)
	}
	if r := h.checkNotResponding(); r.Status != module.StatusFail || !strings.Contains(r.Message, "1 major timeouts in 5s") {
		t.Errorf("not-responding: %s", r.Message)
	}
}

func TestNavdevVars(t *testing.T) {
	got, tr := runChecks(t, "navdev-server-down", map[string]any{"netfs_probe_reachability": false})
	if r := got["nfs.server-reachable"]; r.Status != module.StatusSkip || !strings.Contains(r.Message, "netfs_probe_reachability is off") {
		t.Errorf("reachable = %s %s", r.Status, r.Message)
	}
	for _, c := range tr.calls {
		if strings.Contains(c, "/dev/tcp") {
			t.Errorf("probed with probing off: %q", c)
		}
	}
	got, _ = runChecks(t, "navdev-server", map[string]any{"netfs_ignore_mounts": []any{"/mnt/*"}})
	if _, ok := got["nfs.retrans"]; ok {
		t.Errorf("client checks ran with every mount ignored")
	}
	if _, ok := got["smb.mounts"]; ok {
		t.Errorf("SMB client checks ran with every mount ignored")
	}
	if got["nfs.exports"].Status != module.StatusPass || got["samba.shares"].Status != module.StatusPass {
		t.Errorf("server checks should still run: %v %v", got["nfs.exports"], got["samba.shares"])
	}
}

// A journalctl that cannot run the query (RHEL 7 has no -g) is not a
// clean kernel log: the checks that rest on it skip instead of passing.
func TestKlogUnreadable(t *testing.T) {
	rec := loadRecording(t, "navdev-server")
	withNow(t, rec.RecordedAt)
	for cmd := range rec.Commands {
		if strings.Contains(cmd, "journalctl -k") {
			rec.Commands[cmd] = recorded{Stderr: "journalctl: invalid option -- 'g'\n", Exit: 1}
		}
	}
	rs, err := New().Check(context.Background(), newEnv(&replay{rec: rec}, map[string]any{"sudo": true}))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]module.CheckResult{}
	for _, r := range rs {
		got[r.ID] = r
	}
	expect(t, got, map[string]module.Status{"nfs.not-responding": module.StatusSkip, "nfs.stale": module.StatusSkip})
	if m := got["nfs.stale"].Message; !strings.Contains(m, "invalid option") {
		t.Errorf("stale: %s", m)
	}
}

// A credentials file nav could not stat is unchecked, not private; cred=
// and pass= are the aliases mount.cifs takes.
func TestSMBSecurityCredentials(t *testing.T) {
	h := &host{smb: smbClient{
		fstab: []pkg.FstabEntry{
			{File: "/mnt/a", Type: "cifs", Options: map[string]string{"credentials": "/root/.smbcred"}},
			{File: "/mnt/b", Type: "cifs", Options: map[string]string{"cred": "/etc/smb-b"}},
			{File: "/mnt/c", Type: "cifs", Options: map[string]string{"pass": "hunter2"}},
		},
		credMode: map[string]string{"/etc/smb-b": "644 root"},
	}}
	r := h.checkSMBSecurity(false)
	if r.Status != module.StatusFail {
		t.Errorf("status = %s, want fail", r.Status)
	}
	for _, want := range []string{"/root/.smbcred for /mnt/a not checked", "/etc/smb-b for /mnt/b is mode 644", "password for /mnt/c in plain text"} {
		if !strings.Contains(r.Message, want) {
			t.Errorf("message lacks %q: %s", want, r.Message)
		}
	}
	if strings.Contains(r.Message, "hunter2") {
		t.Error("the password reached the message")
	}
}

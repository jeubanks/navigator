package netfs

import (
	osexec "os/exec"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/pkg/collector/protocol"
	pkg "github.com/jeubanks/navigator/pkg/netfs"
)

func TestAddNamespaces(t *testing.T) {
	h := &host{unavailable: map[string]string{}, sampleSecs: 5}
	h.mounts = pkg.ParseMountinfo("500 69 0:78 / /var/lib/docker/volumes/navvol/_data rw - nfs4 127.0.0.1:/srv/nfs/navtest rw,vers=4.2,addr=127.0.0.1\n")
	if h.mounts[0].Volume != "navvol" {
		t.Fatalf("volume = %q", h.mounts[0].Volume)
	}
	stats := func(age int) string {
		return "device 127.0.0.1:/srv/nfs/navtest mounted on /mnt/navhidden with fstype nfs4 statvers=1.1\n\tage:\t" + strings.Repeat("1", age) +
			"\n\txprt:\ttcp 0 0 2 0 9 100 100 0 100 0 2 0 0\n\tper-op statistics\n\t        READ: 10 12 0 0 0 0 30 40 0\n"
	}
	h.addNamespaces(protocol.MountsResult{Namespaces: []protocol.MountNS{
		{PIDs: []int{900}, Cgroup: "/system.slice/docker-015d74948fe0aaaa.scope", Mountinfo: "60 50 0:78 / /data rw - nfs4 127.0.0.1:/srv/nfs/navtest rw,vers=4.2,addr=127.0.0.1\n"},
		{PIDs: []int{776}, Comm: "systemd-userdbd", Mountinfo: "61 50 0:78 / /var/lib/docker/volumes/navvol/_data rw - nfs4 127.0.0.1:/srv/nfs/navtest rw,vers=4.2\n"},
		{PIDs: []int{1425}, Comm: "sleep", Mountinfo: "70 60 0:90 / /mnt/navhidden rw - nfs4 127.0.0.1:/srv/nfs/navtest rw,vers=4.1,soft,addr=127.0.0.1\n",
			Stats: stats(1), Stats2: stats(2)},
	}})
	if got := h.mounts[0].UsedBy; len(got) != 1 || got[0] != "container 015d74948fe0 at /data" {
		t.Errorf("used by = %v", got)
	}
	if len(h.mounts) != 2 {
		t.Fatalf("mounts = %+v", h.mounts)
	}
	hidden := h.mounts[1]
	if hidden.Namespace != "pid 1425 (sleep)" || hidden.Label() != "/mnt/navhidden (in pid 1425 (sleep))" || hidden.Stats == nil {
		t.Errorf("hidden = %+v", hidden)
	}
	if d := h.sample[hidden.Key()]; d == nil {
		t.Errorf("no sample for %s", hidden.Key())
	}
	if h.collector.Namespaces != 1 {
		t.Errorf("namespaces = %d", h.collector.Namespaces)
	}
	if r := h.checkOptions(); !strings.Contains(r.Message, "/mnt/navhidden (in pid 1425 (sleep)) is a soft read-write mount") {
		t.Errorf("options: %s", r.Message)
	}
	if r := h.checkFstab(); strings.Contains(r.Message, "navhidden") || strings.Contains(r.Message, "navvol") {
		t.Errorf("namespace and volume mounts are not fstab's business: %s", r.Message)
	}
}

// netfs_ignore_mounts holds for namespaces too: the host's ignored mount
// copied into a service's namespace, and a namespace mount the patterns
// name, stay out.
func TestAddNamespacesIgnore(t *testing.T) {
	h := &host{unavailable: map[string]string{}, ignore: []string{"/scratch*"}, ignoredDevs: map[string]bool{"0:78": true}}
	h.addNamespaces(protocol.MountsResult{Namespaces: []protocol.MountNS{
		{PIDs: []int{776}, Comm: "systemd-userdbd", Mountinfo: "61 50 0:78 / /mnt/ignored rw - nfs4 nas:/ignored rw,vers=4.2\n"},
		{PIDs: []int{900}, Comm: "sleep", Mountinfo: "62 50 0:80 / /scratch1 rw - nfs4 nas:/s rw,vers=4.2\n" +
			"63 50 0:81 / /data rw - nfs4 nas:/data rw,vers=4.2\n"},
	}})
	if len(h.mounts) != 1 || h.mounts[0].MountPoint != "/data" {
		t.Errorf("mounts = %+v", h.mounts)
	}
	if h.collector.Namespaces != 1 {
		t.Errorf("namespaces = %d", h.collector.Namespaces)
	}
}

func TestStatPathsSkipHungServers(t *testing.T) {
	h := &host{mounts: pkg.ParseMountinfo("1 0 0:1 / /a rw - nfs4 s1:/a rw,addr=10.0.0.1\n2 0 0:2 / /b rw - nfs4 s2:/b rw,addr=10.0.0.2\n")}
	h.events = pkg.ParseKlog("1795911610 h kernel: nfs: server s2 not responding, still trying\n")
	if got := h.statPaths([]string{"/a", "/b", "/c"}); len(got) != 1 || got[0] != "/a" {
		t.Errorf("paths = %v", got)
	}
	h.statfs = map[string]protocol.Statfs{"/a": {Hung: true, MS: 2000}}
	if r := h.checkStatProbe(20); r.Status != "fail" || !strings.Contains(r.Message, "the mount is hung") {
		t.Errorf("probe: %s", r.Message)
	}
}

func TestRPCPing(t *testing.T) {
	if v := rpcVerdict("80000018000000010000000100000000000000000000000000000000"); v != "ok" {
		t.Errorf("ok reply = %s", v)
	}
	if v := rpcVerdict("80000018000000010000000100000000000000000000000000000002"); v != "this NFS version is not served" {
		t.Errorf("mismatch = %s", v)
	}
	if v := rpcVerdict("none"); v != "no answer" {
		t.Errorf("none = %s", v)
	}
	bash, err := osexec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	cmd := CmdRPCPing([]endpoint{{"127.0.0.1", 2049}}, []int{4}, 2)
	if out, err := osexec.Command(bash, "-n", "-c", cmd).CombinedOutput(); err != nil {
		t.Fatalf("syntax: %v %s", err, out)
	}
	// The call printf writes must be exactly 44 bytes.
	i := strings.Index(cmd, `printf "`)
	j := strings.Index(cmd[i+8:], `"`)
	call := strings.ReplaceAll(cmd[i+8:i+8+j], `\\`, `\`)
	out, err := osexec.Command(bash, "-c", `printf "`+call+`" | wc -c`).Output()
	if err != nil || strings.TrimSpace(string(out)) != "44" {
		t.Errorf("call is %q bytes (%v)", strings.TrimSpace(string(out)), err)
	}
}

func TestReadPaths(t *testing.T) {
	h := &host{mounts: pkg.ParseMountinfo("1 0 0:1 / /mnt/a rw - nfs4 s1:/a rw,addr=10.0.0.1\n2 0 0:2 / /mnt/b rw - nfs4 s2:/b rw,addr=10.0.0.2\n")}
	h.events = pkg.ParseKlog("1795911610 h kernel: nfs: server s2 not responding, still trying\n")
	got := h.readPaths([]string{"/mnt/a/probe", "/mnt/b/probe", "/etc/passwd", "/mnt/a/../../etc/shadow", "rel"})
	if len(got) != 1 || got[0] != "/mnt/a/probe" || len(h.readRefused) != 4 {
		t.Errorf("paths = %v, refused = %v", got, h.readRefused)
	}
	h.reads = protocol.ReadProbeResult{"/mnt/a/probe": {OK: true, Bytes: 64 << 20, MS: 100, MiBps: 640, Direct: true}}
	r := h.checkReadProbe(1000)
	if r.Status != "warn" || !strings.Contains(r.Message, "under netfs_read_min_mibps 1000") || !strings.Contains(r.Message, "its server is not responding") {
		t.Errorf("read probe: %s", r.Message)
	}
}

package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/pkg/collector/protocol"
)

func write(t *testing.T, root, path, body string) {
	t.Helper()
	p := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCgroups(t *testing.T) {
	root := t.TempDir()
	cg := "/system.slice/docker-abc.scope"
	write(t, root, "/proc/42/cgroup", "0::"+cg+"\n")
	write(t, root, "/sys/fs/cgroup"+cg+"/memory.current", "8015872\n")
	write(t, root, "/sys/fs/cgroup"+cg+"/memory.max", "268435456\n")
	write(t, root, "/sys/fs/cgroup"+cg+"/memory.events", "low 0\nhigh 0\nmax 12\noom 3\noom_kill 2\noom_group_kill 0\n")
	write(t, root, "/sys/fs/cgroup"+cg+"/memory.pressure", "some avg10=1.50 avg60=0.20 avg300=0.00 total=1234\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
	write(t, root, "/sys/fs/cgroup"+cg+"/pids.current", "9\n")
	write(t, root, "/proc/43/cgroup", "0::/unlimited\n")
	write(t, root, "/sys/fs/cgroup/unlimited/memory.max", "max\n")
	write(t, root, "/proc/44/cgroup", "12:memory:/docker/abc\n")

	got := readCgroups(FS(root), []int{42, 43, 44, 45})
	c := got["42"]
	if c.Path != cg || c.MemoryCurrent != 8015872 || c.MemoryMax != 256<<20 || c.OOM != 3 || c.OOMKill != 2 || c.PidsCurrent != 9 || c.PressureSome10 != 1.5 {
		t.Errorf("42 = %+v", c)
	}
	if got["43"].MemoryMax != 0 || got["43"].Error != "" {
		t.Errorf("43 = %+v", got["43"])
	}
	if got["44"].Error == "" || got["45"].Error == "" {
		t.Errorf("v1 or missing PIDs should report errors: %+v %+v", got["44"], got["45"])
	}
}

func TestResolv(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/resolv.conf", "# generated\nnameserver 127.0.0.11\nsearch corp.example lab\noptions ndots:0\n;nameserver 1.1.1.1\nnameserver 10.0.10.1\n")
	d := readResolv(filepath.Join(root, "etc/resolv.conf"))
	if d == nil || len(d.Nameservers) != 2 || d.Nameservers[0] != "127.0.0.11" || len(d.Search) != 2 {
		t.Errorf("dns = %+v", d)
	}
	if readResolv(filepath.Join(root, "missing")) != nil {
		t.Error("missing resolv.conf should be nil")
	}
}

func TestRunUnknownKindAndDeadline(t *testing.T) {
	req := protocol.Request{Tasks: []protocol.Task{{ID: "x", Kind: "format-disk"}, {ID: "c", Kind: protocol.KindCgroup, PIDs: []int{1}}}}
	resp := Run(context.Background(), FS(t.TempDir()), req, protocol.Build{Version: "dev"})
	if resp.Proto != protocol.Version || len(resp.Results) != 2 || resp.Results[0].OK || !resp.Results[1].OK {
		t.Fatalf("resp = %+v", resp)
	}
	var cg protocol.CgroupResult
	if err := json.Unmarshal(resp.Results[1].Data, &cg); err != nil || cg["1"].Error == "" {
		t.Errorf("cgroup data = %s", resp.Results[1].Data)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	resp = Run(ctx, FS(t.TempDir()), req, protocol.Build{})
	if !resp.Truncated || len(resp.Results) != 1 {
		t.Errorf("cancelled run = %+v", resp)
	}
}

func TestReadMounts(t *testing.T) {
	linuxPaths(t)
	root := t.TempDir()
	// PID 1 and 2 share the host namespace (a hard link keeps the inode);
	// 300 and 301 share a container's; 400 has one with no network mounts.
	write(t, root, "/proc/1/ns/mnt", "host")
	if err := os.MkdirAll(filepath.Join(root, "proc/self/ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := func(from, to string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, to)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(filepath.Join(root, from), filepath.Join(root, to)); err != nil {
			t.Skip("hard links unavailable:", err)
		}
	}
	link("/proc/1/ns/mnt", "/proc/self/ns/mnt")
	link("/proc/1/ns/mnt", "/proc/2/ns/mnt")
	write(t, root, "/proc/300/ns/mnt", "container")
	link("/proc/300/ns/mnt", "/proc/301/ns/mnt")
	write(t, root, "/proc/400/ns/mnt", "empty")
	write(t, root, "/proc/300/mountinfo", "1 0 253:0 / / rw - xfs /dev/root rw\n"+
		"50 1 0:78 / /data rw - nfs4 nas:/data rw,vers=4.2,addr=10.0.0.5\n")
	write(t, root, "/proc/300/mountstats", "device /dev/root mounted on / with fstype xfs\n"+
		"device nas:/data mounted on /data with fstype nfs4 statvers=1.1\n\tage:\t5\n")
	write(t, root, "/proc/300/comm", "nginx\n")
	write(t, root, "/proc/300/cgroup", "0::/system.slice/docker-015d74948fe0abc.scope\n")
	write(t, root, "/proc/400/mountinfo", "1 0 253:0 / / rw - xfs /dev/root rw\n")
	res := readMounts(context.Background(), FS(root), 0)
	if res.Scanned != 5 || len(res.Namespaces) != 1 {
		t.Fatalf("res = %+v", res)
	}
	ns := res.Namespaces[0]
	if len(ns.PIDs) != 2 || ns.PIDs[0] != 300 || ns.Comm != "nginx" || !strings.Contains(ns.Mountinfo, "nas:/data") ||
		strings.Contains(ns.Mountinfo, "xfs") || !strings.Contains(ns.Stats, "age:") || strings.Contains(ns.Stats, "/dev/root") {
		t.Errorf("ns = %+v", ns)
	}
}

func TestStatfsProbe(t *testing.T) {
	linuxPaths(t)
	dir := t.TempDir()
	got := readStatfs([]string{dir, "relative", filepath.Join(dir, "missing")}, 2000)
	if !got[dir].OK || got["relative"].Error == "" || got[filepath.Join(dir, "missing")].OK {
		t.Errorf("statfs = %+v", got)
	}
}

func TestReadProbe(t *testing.T) {
	linuxPaths(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "probe")
	if err := os.WriteFile(p, make([]byte, 3<<20), 0o644); err != nil {
		t.Fatal(err)
	}
	got := readProbe([]string{p, dir, filepath.Join(dir, "missing"), "rel"}, 2, 5000)
	if r := got[p]; !r.OK || r.Bytes != 2<<20 || r.MiBps <= 0 {
		t.Errorf("probe = %+v", r)
	}
	if got[dir].OK || got[filepath.Join(dir, "missing")].OK || got["rel"].Error == "" {
		t.Errorf("bad paths = %+v", got)
	}
	if b, err := os.ReadFile(p); err != nil || len(b) != 3<<20 {
		t.Error("the probe changed the file")
	}
}

// linuxPaths skips tests of collector tasks that take absolute POSIX
// paths: the collector runs on Linux only.
func linuxPaths(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the collector reads POSIX paths on Linux targets")
	}
}

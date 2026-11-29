package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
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

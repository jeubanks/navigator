package netfs

import (
	"context"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/netfs"
	"github.com/jeubanks/navigator/pkg/topology"
)

// TestJoinNavdev joins navdev with itself: it mounts its own export and
// share over loopback.
func TestJoinNavdev(t *testing.T) {
	rec := loadRecording(t, "navdev-server")
	withNow(t, rec.RecordedAt)
	env := newEnv(&replay{rec: rec}, map[string]any{"sudo": true})
	rs, err := New().Check(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := joinOf(rs); !ok {
		t.Fatal("no join data on the results")
	}
	got := New().Join(module.JoinInput{Targets: []module.TargetChecks{{Target: env.Target, Module: "netfs", Checks: rs}}})
	ids := map[string]module.CheckResult{}
	for _, r := range got {
		ids[r.ID] = r
	}
	for _, id := range []string{CheckExportMatch, CheckShareMatch, CheckVersionMatch, CheckClock} {
		if ids[id].Status != module.StatusPass || ids[id].Target != "navdev" {
			t.Errorf("%s = %+v", id, ids[id])
		}
	}
}

func checksWith(d joinData) []module.CheckResult {
	h := &host{hostAddrs: d.Addresses, fqdn: d.FQDN, clock: d.Clock}
	for _, m := range d.Mounts {
		h.mounts = append(h.mounts, netfs.Mount{Type: m.Type, Server: m.Server, ServerAddr: m.ServerAddr, Remote: m.Remote,
			MountPoint: m.MountPoint, Version: m.Version, Sec: m.Sec, ReadOnly: m.ReadOnly, Options: map[string]string{"clientaddr": m.ClientAddr}})
	}
	h.server = &server{present: d.Exports != nil, served: d.Exports, versions: d.Versions, identity: identity{idmapDomain: d.Domain}}
	{
		if d.Starved {
			h.server.pool = &netfs.Pool{Enqueued: 1000, Woken: 500}
		}
		if d.Shares != nil {
			conf := netfs.SmbConf{"global": {}}
			for n, s := range d.Shares {
				conf[n] = map[string]string{"path": s.Path, "read only": map[bool]string{true: "Yes", false: "No"}[s.ReadOnly]}
			}
			h.server.samba = &samba{present: true, conf: conf}
		}
	}
	out := []module.CheckResult{{ID: "nfs.mounts"}}
	lat := module.CheckResult{}
	for _, m := range d.Mounts {
		if m.Slow {
			lat = module.CheckResult{Status: module.StatusWarn, Message: m.MountPoint + " READ: 90 ms"}
		}
	}
	h.attachJoin(out, lat)
	return out
}

func TestJoinTwoHosts(t *testing.T) {
	nas := joinData{
		Addresses: []string{"10.0.10.30"}, FQDN: "nas.lab", Clock: 1000,
		Exports:  netfs.ParseExports("/data 10.0.20.0/24(rw)\n/pub 10.0.10.0/24(ro,sec=sys)\n/krb 10.0.10.0/24(rw,sec=krb5p)\n"),
		Versions: map[string]bool{"3": true, "4": true, "4.1": true, "4.2": true}, Domain: "lab.example", Starved: true,
		Shares: map[string]joinShare{"docs": {Path: "/srv/docs", ReadOnly: true}},
	}
	c1 := joinData{Addresses: []string{"10.0.10.20"}, Clock: 1400, Domain: "corp.example", Mounts: []joinMount{
		{Type: "nfs4", Server: "nas.lab", ServerAddr: "10.0.10.30", Remote: "/data/x", MountPoint: "/mnt/data", Version: "4.0", Sec: "sys", Slow: true},
		{Type: "nfs4", Server: "nas.lab", ServerAddr: "10.0.10.30", Remote: "/pub", MountPoint: "/mnt/pub", Version: "4.2", Sec: "sys"},
		{Type: "nfs4", Server: "nas.lab", ServerAddr: "10.0.10.30", Remote: "/gone", MountPoint: "/mnt/gone", Version: "4.2"},
		{Type: "nfs4", Server: "nas.lab", ServerAddr: "10.0.10.30", Remote: "/krb", MountPoint: "/mnt/krb", Version: "4.2", Sec: "krb5p"},
		{Type: "cifs", Server: "10.0.10.30", ServerAddr: "10.0.10.30", Remote: "docs", MountPoint: "/mnt/docs", Version: "3.1.1"},
		{Type: "cifs", Server: "10.0.10.30", ServerAddr: "10.0.10.30", Remote: "missing", MountPoint: "/mnt/missing", Version: "3.1.1"},
	}}
	c2 := joinData{Addresses: []string{"10.0.20.5"}, Clock: 1000, Mounts: []joinMount{
		{Type: "nfs4", Server: "nas", ServerAddr: "10.0.10.30", Remote: "/data", MountPoint: "/data", Version: "4.2", Slow: true},
	}}
	snap := &topology.Snapshot{
		Devices: []topology.Device{
			{ID: "c1", Targets: []string{"c1"}, Interfaces: []topology.Interface{{Name: "eth0", MTU: 9000}}},
			{ID: "sw", Interfaces: []topology.Interface{{Name: "p1", MTU: 9000}, {Name: "p2", MTU: 1500}}},
			{ID: "nas", Targets: []string{"nas"}, Interfaces: []topology.Interface{{Name: "eth0", MTU: 9000}}},
		},
		Links: []topology.Link{
			{A: topology.Endpoint{Device: "c1", Interface: "eth0"}, B: topology.Endpoint{Device: "sw", Interface: "p1"}},
			{A: topology.Endpoint{Device: "sw", Interface: "p2"}, B: topology.Endpoint{Device: "nas", Interface: "eth0"}},
		},
	}
	in := module.JoinInput{Map: snap, Targets: []module.TargetChecks{
		{Target: inventory.Target{Name: "nas", Address: "10.0.10.30"}, Module: "netfs", Checks: checksWith(nas)},
		{Target: inventory.Target{Name: "c1", Address: "10.0.10.20"}, Module: "netfs", Checks: checksWith(c1)},
		{Target: inventory.Target{Name: "c2", Address: "10.0.20.5"}, Module: "netfs", Checks: checksWith(c2)},
	}}
	got := map[string]module.CheckResult{}
	for _, r := range New().Join(in) {
		got[r.Target+" "+r.ID] = r
	}
	want := map[string][]string{
		"c1 " + CheckExportMatch:  {"export /data does not list this client's addresses", "/mnt/pub on c1 from nas is mounted read-write but nas exports /pub read-only", "nas does not export /gone"},
		"c1 " + CheckVersionMatch: {"/mnt/data on c1 from nas uses NFS 4.0 but the server offers 4.2"},
		"c1 " + CheckIdmapMatch:   {"client ID-mapping domain corp.example, server lab.example"},
		"c1 " + CheckShareMatch:   {"nas has no share [missing]", "[docs] is read only on nas"},
		"c1 " + CheckClock:        {"clocks differ by 400s"},
		"c1 " + CheckPathMTU:      {"an endpoint sends MTU 9000 but sw p2 on the path has 1500"},
		"nas " + CheckServerLoad:  {"2 clients are slow to nas (c1, c2)", "the server, not the network, is the bottleneck"},
	}
	for k, subs := range want {
		r, ok := got[k]
		if !ok {
			t.Errorf("no %s; got %v", k, got)
			continue
		}
		for _, s := range subs {
			if !strings.Contains(r.Message, s) {
				t.Errorf("%s lacks %q: %s", k, s, r.Message)
			}
		}
	}
	if r := got["c2 "+CheckExportMatch]; r.Status != module.StatusPass {
		t.Errorf("c2 is in 10.0.20.0/24 and may mount /data: %s", r.Message)
	}
	if r := got["c1 "+CheckExportMatch]; r.Status != module.StatusFail {
		t.Errorf("c1 export-match status %s", r.Status)
	}
}

func TestLatencyTrend(t *testing.T) {
	mk := func(rtt float64) []module.CheckResult {
		return checksWithRTT(joinData{Mounts: []joinMount{{Type: "nfs4", Server: "nas", MountPoint: "/data", Remote: "/data"}}}, map[string]float64{"READ": rtt})
	}
	tgt := inventory.Target{Name: "c1"}
	in := module.JoinInput{
		Targets:  []module.TargetChecks{{Target: tgt, Module: "netfs", Checks: mk(12)}},
		Previous: []module.TargetChecks{{Target: tgt, Module: "netfs", Checks: mk(2)}},
	}
	got := New().Join(in)
	if len(got) != 1 || got[0].ID != CheckLatencyTrend || got[0].Status != module.StatusWarn || !strings.Contains(got[0].Message, "/data READ round trips rose from 2.0 ms to 12.0 ms") {
		t.Fatalf("trend = %+v", got)
	}
	in.Targets[0].Checks = mk(3) // 1.5x and +1 ms: noise
	if got := New().Join(in); len(got) != 1 || got[0].Status != module.StatusPass {
		t.Errorf("small change = %+v", got)
	}
	in.Previous = nil
	if got := New().Join(in); len(got) != 0 {
		t.Errorf("no saved run = %+v", got)
	}
}

func checksWithRTT(d joinData, rtt map[string]float64) []module.CheckResult {
	out := checksWith(d)
	m := out[0].Details[joinKey].(map[string]any)
	ms := m["mounts"].([]any)
	r := map[string]any{}
	for k, v := range rtt {
		r[k] = v
	}
	ms[0].(map[string]any)["rtt_ms"] = r
	return out
}

// exportMatch runs netfs.export-match for one mount of client c against
// server exports.
func exportMatch(exports string, c joinData, m joinMount) module.CheckResult {
	srv := side{target: inventory.Target{Name: "nas", Address: "10.0.10.30"}, data: &joinData{Exports: netfs.ParseEtab(exports)}}
	cl := side{target: inventory.Target{Name: "c1"}, data: &c}
	v := newVerdict()
	matchExport(v, m.MountPoint, cl, srv, m)
	return v.result(CheckExportMatch, "ok")
}

// NFSv4 paths are relative to the fsid=0 export, and a v4 client may
// mount the pseudo file system above the exports.
func TestExportMatchPseudoRoot(t *testing.T) {
	c := joinData{Addresses: []string{"10.0.10.20"}}
	root := "/srv/nfs\t*(rw,fsid=0)\n/srv/nfs/data\t10.0.10.0/24(rw)\n"
	for _, remote := range []string{"/", "/data", "/data/sub", "/srv/nfs/data"} {
		m := joinMount{Type: "nfs4", Remote: remote, MountPoint: "/mnt", Version: "4.2"}
		if r := exportMatch(root, c, m); r.Status != module.StatusPass {
			t.Errorf("v4 %s with fsid=0: %s %s", remote, r.Status, r.Message)
		}
	}
	m := joinMount{Type: "nfs4", Remote: "/other", MountPoint: "/mnt", Version: "4.2"}
	if r := exportMatch(root, c, m); r.Status != module.StatusPass {
		// /srv/nfs/other is inside the fsid=0 export itself.
		t.Errorf("v4 /other under the root export: %s %s", r.Status, r.Message)
	}
	narrow := "/srv/nfs\t10.9.0.0/24(rw,fsid=0)\n/srv/nfs/data\t10.0.10.0/24(rw)\n"
	if r := exportMatch(narrow, c, m); r.Status != module.StatusFail {
		t.Errorf("v4 /other where the root does not list the client: %s %s", r.Status, r.Message)
	}
	// NFSv3 has no pseudo file system: its paths are the server's.
	m = joinMount{Type: "nfs", Remote: "/data", MountPoint: "/mnt", Version: "3"}
	if r := exportMatch(root, c, m); r.Status != module.StatusFail {
		t.Errorf("v3 /data: %s %s", r.Status, r.Message)
	}
	// Without fsid=0, v4 may still mount "/" to reach the exports below.
	plain := "/srv/nfs/data\t10.0.10.0/24(rw)\n"
	m = joinMount{Type: "nfs4", Remote: "/", MountPoint: "/mnt", Version: "4.1"}
	if r := exportMatch(plain, c, m); r.Status != module.StatusPass {
		t.Errorf("v4 / over the pseudo fs: %s %s", r.Status, r.Message)
	}
	if r := exportMatch(plain, joinData{Addresses: []string{"192.168.1.9"}}, m); r.Status != module.StatusFail || !strings.Contains(r.Message, "no export under /") {
		t.Errorf("v4 / from an address no export lists: %s %s", r.Status, r.Message)
	}
}

// clientaddr= names the address the mount uses: another address of the
// host (docker0) must not make an export match.
func TestExportMatchClientAddr(t *testing.T) {
	exports := "/data\t172.17.0.0/16(rw)\n"
	c := joinData{Addresses: []string{"10.0.10.20", "172.17.0.1"}}
	m := joinMount{Type: "nfs4", Remote: "/data", MountPoint: "/mnt", Version: "4.2", ClientAddr: "10.0.10.20"}
	if r := exportMatch(exports, c, m); r.Status != module.StatusFail {
		t.Errorf("clientaddr 10.0.10.20 is not in 172.17.0.0/16: %s %s", r.Status, r.Message)
	}
	m.ClientAddr = ""
	if r := exportMatch(exports, c, m); r.Status != module.StatusPass {
		t.Errorf("without clientaddr any address may be the one: %s %s", r.Status, r.Message)
	}
	m.ClientAddr = "0.0.0.0"
	if r := exportMatch(exports, c, m); r.Status != module.StatusPass {
		t.Errorf("clientaddr 0.0.0.0 names no address: %s %s", r.Status, r.Message)
	}
}

// //server/share/sub mounts a directory inside [share].
func TestShareMatchSubdirectory(t *testing.T) {
	srv := side{target: inventory.Target{Name: "nas"}, data: &joinData{Shares: map[string]joinShare{"share": {Path: "/srv/share", ReadOnly: true}}}}
	v := newVerdict()
	matchShare(v, "/mnt/sub", srv, joinMount{Type: "cifs", Remote: "Share/sub/dir", MountPoint: "/mnt/sub"})
	r := v.result(CheckShareMatch, "ok")
	if r.Status != module.StatusWarn || !strings.Contains(r.Message, "[Share] is read only") {
		t.Errorf("share-match = %s %s", r.Status, r.Message)
	}
}

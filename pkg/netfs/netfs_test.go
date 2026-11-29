package netfs

import (
	"testing"
	"time"
)

func TestParseMountinfo(t *testing.T) {
	mi := `22 1 253:0 / / rw,relatime shared:1 - xfs /dev/mapper/root rw
500 69 0:78 / /mnt/nfs\040data rw,relatime shared:494 - nfs4 [fd00::5]:/srv/data rw,vers=4.2,hard,proto=tcp6,sec=krb5p,addr=fd00::5
496 69 0:75 / /mnt/smb rw,relatime - cifs //fs1/share rw,vers=3.1.1,soft,addr=10.0.0.9
`
	ms := ParseMountinfo(mi)
	if len(ms) != 2 {
		t.Fatalf("%d mounts", len(ms))
	}
	n := ms[0]
	if n.MountPoint != "/mnt/nfs data" || n.Server != "fd00::5" || n.Remote != "/srv/data" || n.Version != "4.2" || !n.Hard || n.Sec != "krb5p" || n.Address() != "fd00::5" || n.Port() != 2049 {
		t.Errorf("nfs = %+v", n)
	}
	s := ms[1]
	if s.Server != "fs1" || s.Remote != "share" || s.Hard || s.Port() != 445 || s.Version != "3.1.1" {
		t.Errorf("smb = %+v", s)
	}
}

const statsA = `device sysfs mounted on /sys with fstype sysfs
device nas:/data mounted on /data with fstype nfs4 statvers=1.1
	opts:	rw,vers=4.2
	age:	100
	xprt:	tcp 0 0 2 0 9 1000 1000 0 1000 50 2 0 0
	per-op statistics
	        NULL: 1 1 0 44 24 0 0 0 0
	        READ: 100 102 0 1 2 30 200 260 0
	       WRITE: 0 0 0 0 0 0 0 0 0
`
const statsB = `device nas:/data mounted on /data with fstype nfs4 statvers=1.1
	age:	105
	xprt:	tcp 0 0 2 0 9 1100 1100 0 1100 80 2 0 0
	per-op statistics
	        READ: 150 160 1 1 2 40 700 900 2
`

func TestMountstatsAndSample(t *testing.T) {
	a, b := ParseMountstats(statsA)["/data"], ParseMountstats(statsB)["/data"]
	if a == nil || b == nil || len(ParseMountstats(statsA)) != 1 {
		t.Fatal("parse")
	}
	if a.Xprt.Sends != 1000 || a.Xprt.BacklogSum != 50 || a.Xprt.Connects != 2 || a.Ops["READ"].Retrans() != 2 || a.Ops["READ"].AvgRTT() != 2 {
		t.Errorf("a = %+v", a)
	}
	if _, ok := a.Ops["WRITE"]; ok {
		t.Error("unused ops should be left out")
	}
	d := b.Sub(a, 5)
	r := d.Ops["READ"]
	if r.Ops != 50 || r.Retrans() != 8 || r.MajorTimeouts != 1 || r.AvgRTT() != 10 || d.Xprt.Sends != 100 || d.Xprt.BacklogSum != 30 || d.Sampled != 5 || r.Errors != 2 {
		t.Errorf("diff = %+v %+v", d, r)
	}
	if _, ok := d.Ops["NULL"]; !ok {
		// NULL vanished between readings: its difference is negative, kept.
		t.Log("NULL dropped")
	}
}

func TestKlog(t *testing.T) {
	log := `1795911610.671901 navdev kernel: nfs: server 10.0.0.5 not responding, still trying
1795911600.000000 navdev kernel: nfs: server 10.0.0.6 not responding, still trying
1795911643.909759 navdev kernel: nfs: server 10.0.0.5 OK
1795911700.1 navdev kernel: NFS: stale file handle on /data/x
1795911800 navdev kernel: CIFS: VFS: \\fs1 has not responded in 180 seconds. Reconnecting...
garbage line
`
	ev := ParseKlog(log)
	if len(ev) != 5 || ev[0].Server != "10.0.0.6" {
		t.Fatalf("events = %+v", ev)
	}
	kinds := map[string]int{}
	for _, e := range ev {
		kinds[e.Kind]++
	}
	if kinds["not-responding"] != 2 || kinds["ok"] != 1 || kinds["stale"] != 1 || kinds["smb-not-responding"] != 1 {
		t.Errorf("kinds = %v", kinds)
	}
	if o := Outages(append(ev, Event{Kind: "not-responding", Server: "10.0.0.6"})); o["10.0.0.5"] != 1 || o["10.0.0.6"] != 1 {
		t.Errorf("outages = %v", o)
	}
	u := Unanswered(ev)
	if len(u) != 1 || u["10.0.0.6"] != time.Unix(1795911600, 0).UTC() {
		t.Errorf("unanswered = %v", u)
	}
}

func TestFstab(t *testing.T) {
	f := ParseFstab("# c\nUUID=x / xfs defaults 0 0\nnas:/a /mnt/a nfs4 _netdev,nofail 0 0\n//fs/s /mnt/s cifs credentials=/root/c 0 0\n")
	if len(f) != 2 || f[0].File != "/mnt/a" || f[0].Options["_netdev"] != "" || f[1].Type != "cifs" {
		t.Errorf("fstab = %+v", f)
	}
	if _, ok := f[0].Options["nofail"]; !ok {
		t.Error("nofail missing")
	}
}

func TestExports(t *testing.T) {
	conf := ParseExports(`# comment
"/srv/my data" -sync 10.0.0.0/24(rw) *.lab(ro,async)
/pub
/a \
  host1(rw,no_root_squash)
`)
	if len(conf) != 4 {
		t.Fatalf("exports = %+v", conf)
	}
	if conf[0].Path != "/srv/my data" || !conf[0].Has("sync") || !conf[0].Has("rw") || conf[1].Client != "*.lab" || !conf[1].Has("async") {
		t.Errorf("first line = %+v %+v", conf[0], conf[1])
	}
	if !conf[2].World() || conf[3].Client != "host1" || !conf[3].Has("no_root_squash") {
		t.Errorf("rest = %+v %+v", conf[2], conf[3])
	}
	etab := ParseEtab("/srv/nfs/navtest\t127.0.0.1(rw,sync,root_squash)\n/srv/nfs/navtest\t10.0.10.0/24(rw,sync)\n")
	if len(etab) != 2 || etab[1].Client != "10.0.10.0/24" {
		t.Errorf("etab = %+v", etab)
	}
	if p, ok := etab[1].Prefix(); !ok || p.Bits() != 24 {
		t.Errorf("prefix = %v", p)
	}
	if d := Diff(conf, etab); len(d) != 4 {
		t.Errorf("diff = %v", d)
	}
	m := Export{Client: "10.0.0.0/255.255.0.0"}
	if p, ok := m.Prefix(); !ok || p.Bits() != 16 {
		t.Errorf("mask = %v", p)
	}
}

func TestServerCounters(t *testing.T) {
	v := ParseVersions("-2 +3 +4 +4.1 +4.2\n")
	if v["2"] || !v["3"] || !v["4.2"] {
		t.Errorf("versions = %v", v)
	}
	p, ok := ParsePoolStats("# pool packets-arrived sockets-enqueued threads-woken threads-timedout\n0 80 170 167 0\n1 10 20 10 0\n")
	if !ok || p.Packets != 90 || p.Waited() != 13 {
		t.Errorf("pool = %+v", p)
	}
	if n := NfsdThreads("rc 0 0 657\nth 16 0 0.000\n"); n != 16 {
		t.Errorf("threads = %d", n)
	}
}

func TestCIFSDebugAndStats(t *testing.T) {
	dd := `Display Internal CIFS Data Structures for Debugging
Servers: 
1) ConnectionId: 0x1 Hostname: 127.0.0.1 
Number of credits: 443,1,1 Dialect 0x311 posix
TCP status: 1 Instance: 1
Encryption: Negotiated cipher (AES128-GCM)

	Sessions: 
	1) Address: 127.0.0.1 Uses: 1 Capability: 0x30006f	Session Status: 1 
	Security type: RawNTLMSSP  SessionId: 0xba245f3

	Shares: 
	0) IPC: \\127.0.0.1\IPC$ Mounts: 1 DevInfo: 0x0 Attributes: 0x0
	PathComponentMax: 0 Status: 1 type: 0 Serial Number: 0x0

	1) \\127.0.0.1\navtest Mounts: 1 DevInfo: 0x20 Attributes: 0x1006f
	PathComponentMax: 255 Status: 1 type: DISK Serial Number: 0x8e595abf

	Server interfaces: 3	Last updated: 100 seconds ago
	1)	Speed: Unknown
`
	s := ParseCIFSDebug(dd)
	if len(s) != 1 || s[0].Host != "127.0.0.1" || s[0].Dialect != "3.1.1" || s[0].TCPStatus != 1 || len(s[0].Sessions) != 1 {
		t.Fatalf("servers = %+v", s)
	}
	ses := s[0].Sessions[0]
	if ses.Security != "RawNTLMSSP" || ses.Status != 1 || len(ses.Shares) != 1 || ses.Shares[0].Path != `\\127.0.0.1\navtest` || ses.Shares[0].Status != 1 {
		t.Errorf("session = %+v", ses)
	}
	if ParseCIFSDebug("Display Internal CIFS Data Structures for Debugging\nCIFS Version 2.61\n") != nil {
		t.Error("header only should give nothing")
	}
	st := ParseCIFSStats("0 session 2 share reconnects\n1) \\\\h\\s\nCreates: 6 total 1 failed\nReads: 1 total 0 failed\n2) \\\\h\\ok\nReads: 3 total 0 failed\n")
	if st.ShareReconnects != 2 || st.FailedOps[`\\h\s`] != 1 || len(st.FailedOps) != 1 {
		t.Errorf("stats = %+v", st)
	}
}

func TestTestparm(t *testing.T) {
	c := ParseTestparm("# Global parameters\n[global]\n\tsecurity = USER\n\tworkgroup = SAMBA\n[homes]\n\tread only = No\n[printers]\n\tprintable = Yes\n[print$]\n\tpath = /var/lib/samba/drivers\n[Data]\n\tpath = /srv/data\n")
	if c.Global("security") != "USER" || c["data"]["path"] != "/srv/data" {
		t.Errorf("conf = %v", c)
	}
	sh := c.Shares()
	if len(sh) != 2 {
		t.Errorf("shares = %v", sh)
	}
	ss, err := ParseSmbstatus(`{"sessions": {"1": {"username": "john", "remote_machine": "127.0.0.1", "session_dialect": "SMB3_11", "encryption": {"degree": "none"}, "signing": {"degree": "partial"}}}}`)
	if err != nil || len(ss) != 1 || ss[0].Dialect != "SMB3_11" || ss[0].Signing.Degree != "partial" {
		t.Errorf("sessions = %+v %v", ss, err)
	}
}

// /etc/exports may spell a space as \040, as etab does: both must decode
// to the same path or drift checks see two different exports.
func TestExportsOctalEscapes(t *testing.T) {
	conf := ParseExports("/srv/my\\040data 10.0.0.0/24(rw)\n")
	etab := ParseEtab("/srv/my\\040data\t10.0.0.0/24(rw,sync)\n")
	if len(conf) != 1 || conf[0].Path != "/srv/my data" {
		t.Fatalf("exports = %+v", conf)
	}
	if d := Diff(conf, etab); len(d) != 0 {
		t.Errorf("diff = %v", d)
	}
}

func TestPseudoRoot(t *testing.T) {
	if p := PseudoRoot(ParseEtab("/srv/nfs/data\t*(rw)\n/srv/nfs\t*(rw,fsid=0)\n")); p != "/srv/nfs" {
		t.Errorf("fsid=0 root = %q", p)
	}
	if p := PseudoRoot(ParseExports("/exports *(ro,fsid=root)\n")); p != "/exports" {
		t.Errorf("fsid=root root = %q", p)
	}
	if p := PseudoRoot(ParseExports("/srv *(rw,fsid=1)\n")); p != "" {
		t.Errorf("fsid=1 root = %q", p)
	}
}

// testparm prints a share parameter set in [global] only there; every
// share inherits it unless it sets its own, under any synonym.
func TestSmbConfShareInheritsGlobal(t *testing.T) {
	c := ParseTestparm("[global]\n\tread only = No\n\tguest ok = Yes\n\tsecurity = USER\n[a]\n\tpath = /srv/a\n[b]\n\tpath = /srv/b\n\twriteable = No\n\tpublic = No\n")
	a := c.Share("A")
	if a["read only"] != "No" || a["guest ok"] != "Yes" || a["path"] != "/srv/a" {
		t.Errorf("a = %v", a)
	}
	b := c.Share("b")
	if _, ok := b["read only"]; ok || b["writeable"] != "No" {
		t.Errorf("b's writeable must replace [global]'s read only: %v", b)
	}
	if _, ok := b["guest ok"]; ok || b["public"] != "No" {
		t.Errorf("b's public must replace [global]'s guest ok: %v", b)
	}
	if c.Share("none") != nil {
		t.Error("a missing share has parameters")
	}
	if _, ok := c["a"]["read only"]; ok {
		t.Error("Share changed the parsed section")
	}
}

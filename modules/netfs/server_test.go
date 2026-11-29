package netfs

import (
	"strings"
	"testing"

	"github.com/jeubanks/navigator/pkg/module"
	pkg "github.com/jeubanks/navigator/pkg/netfs"
)

func TestNavdevServer(t *testing.T) {
	got, tr := runChecks(t, "navdev-server", map[string]any{"sudo": true})
	expect(t, got, map[string]module.Status{
		"nfs.server-running": module.StatusPass, "nfs.exports": module.StatusPass, "nfs.exports-drift": module.StatusPass,
		"nfs.threads": module.StatusPass, "nfs.versions": module.StatusPass, "nfs.firewall": module.StatusWarn,
		"nfs.export-space": module.StatusPass, "nfs.selinux": module.StatusPass, "nfs.idmap": module.StatusSkip, "nfs.kerberos": module.StatusSkip,
		"nfs.mounts": module.StatusPass,
	})
	if m := got["nfs.firewall"].Message; !strings.Contains(m, "zone public allows nfs but not mountd and rpc-bind") || strings.Contains(m, "docker") {
		t.Errorf("firewall: %s", m)
	}
	if m := got["nfs.versions"].Message; m != "serving NFS 3, 4, 4.1, 4.2" {
		t.Errorf("versions: %s", m)
	}
	sudo := 0
	for _, c := range tr.calls {
		if strings.HasPrefix(c, "sudo -n ") {
			sudo++
		}
	}
	if sudo != 4 {
		t.Errorf("want sudo only for nfsd versions, the firewall, CIFS sessions and smbstatus; got %d sudo calls", sudo)
	}
}

func TestNavdevServerWithoutSudo(t *testing.T) {
	got, _ := runChecks(t, "navdev-server", nil)
	if r := got["nfs.versions"]; r.Status != module.StatusSkip || !strings.Contains(r.Message, "needs root") {
		t.Errorf("versions: %s %s", r.Status, r.Message)
	}
	if r := got["nfs.firewall"]; r.Status != module.StatusSkip {
		t.Errorf("firewall: %s %s", r.Status, r.Message)
	}
	if r := got["nfs.server-running"]; r.Status != module.StatusPass || !strings.Contains(r.Message, "not read: needs root") {
		t.Errorf("running: %s %s", r.Status, r.Message)
	}
}

func TestNavdevServerBad(t *testing.T) {
	got, _ := runChecks(t, "navdev-server-bad", map[string]any{"sudo": true})
	ex := got["nfs.exports"]
	if ex.Status != module.StatusFail {
		t.Errorf("exports status %s", ex.Status)
	}
	for _, want := range []string{
		"/srv/nfs/navbad to 198.18.0.0/15 has no_root_squash: root on any of those clients",
		"/srv/nfs/navbad to 198.18.0.0/15 is read-write to a network wider than /24",
		"allows insecure", "is async", "/srv/nfs/navbad to 198.18.0.0/15: the path does not exist",
		// exportfs could not stat it, yet etab lists it.
		"/srv/nfs/navgone to 127.0.0.1: the path does not exist",
	} {
		if !strings.Contains(ex.Message, want) {
			t.Errorf("exports lacks %q: %s", want, ex.Message)
		}
	}
	dr := got["nfs.exports-drift"]
	for _, want := range []string{"/etc/exports has /srv/nfs/navlater 127.0.0.1 but the server does not serve it"} {
		if dr.Status != module.StatusWarn || !strings.Contains(dr.Message, want) {
			t.Errorf("drift lacks %q: %s", want, dr.Message)
		}
	}
}

func TestExportRules(t *testing.T) {
	s := &server{
		served: pkg.ParseExports("/data *(rw,no_root_squash)\n/ 10.0.0.0/255.255.0.0(ro)\n/pub 10.1.2.0/24(rw,root_squash)\n"),
		paths:  map[string]pathInfo{"/data": {exists: true}},
	}
	r := s.checkExports(24)
	for _, want := range []string{"/data to * has no_root_squash", "/data to * is read-write to everyone", "/ to 10.0.0.0/255.255.0.0 exports the root file system"} {
		if !strings.Contains(r.Message, want) {
			t.Errorf("lacks %q: %s", want, r.Message)
		}
	}
	if strings.Contains(r.Message, "/pub") {
		t.Errorf("a /24 rw export is fine: %s", r.Message)
	}
}

func TestKerberosChecks(t *testing.T) {
	h := &host{
		mounts: pkg.ParseMountinfo("36 25 0:40 / /sec rw - nfs4 kdc-nas:/sec rw,vers=4.2,sec=krb5p,addr=10.1.1.5\n"),
		units:  map[string]unit{"rpc-gssd.service": {active: "inactive"}, "gssproxy.service": {active: "inactive"}},
		server: &server{identity: identity{idmapDomain: "corp.example", dnsDomain: "lab.example", ntpSynced: "no"}},
	}
	k := h.checkKerberos()
	for _, want := range []string{"/etc/krb5.keytab does not exist", "neither rpc-gssd nor gssproxy is running", "not NTP-synchronized"} {
		if !strings.Contains(k.Message, want) {
			t.Errorf("kerberos lacks %q: %s", want, k.Message)
		}
	}
	if i := h.checkIdmap(); i.Status != module.StatusWarn || !strings.Contains(i.Message, "corp.example differs from the DNS domain lab.example") {
		t.Errorf("idmap: %s", i.Message)
	}
}

func TestParseZones(t *testing.T) {
	z := parseZones(`docker (active)
  target: ACCEPT
  interfaces: docker0
  services:
public (default, active)
  target: default
  interfaces: ens18
  services: cockpit nfs ssh
  ports: 20048/tcp
trusted
  target: ACCEPT
`)
	if !z["docker"].containerOnly() || !z["docker"].allows("nfs", "2049/tcp") || !z["public"].active || !z["public"].allows("mountd", "20048/tcp") || z["trusted"].active {
		t.Errorf("zones = %+v", z)
	}
}

func TestUFWAllows(t *testing.T) {
	status := `Status: active

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW       Anywhere
2049                       ALLOW       10.0.10.0/24
139,445/tcp                DENY        Anywhere
Samba (v6)                 ALLOW       Anywhere (v6)
5000:5100/tcp              ALLOW       Anywhere
53/udp                     ALLOW       Anywhere
`
	cases := []struct {
		port int
		apps []string
		want bool
	}{
		{2049, []string{"NFS"}, true},
		{445, nil, false},              // only a DENY names it
		{445, []string{"Samba"}, true}, // by profile
		{5050, nil, true},              // range
		{53, nil, false},               // udp only
		{111, nil, false},
	}
	for _, c := range cases {
		if got := ufwAllows(status, c.port, c.apps...); got != c.want {
			t.Errorf("ufwAllows(%d, %v) = %v, want %v", c.port, c.apps, got, c.want)
		}
	}
	if !ufwAllows("Status: inactive\n", 445) {
		t.Error("inactive ufw should allow")
	}
}

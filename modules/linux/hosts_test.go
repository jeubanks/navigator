package linux

import (
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/transport"
	"github.com/jeubanks/navigator/pkg/transport/sshtest"
)

// sshHost serves a testdata host directory over the in-process SSH server
// and returns an Env for a target on it.
func sshHost(t *testing.T, host string, vars map[string]any) (*module.Env, *sshtest.Server) {
	t.Helper()
	return sshHostBecome(t, host, vars, "", nil)
}

// sshHostBecome is sshHost with become credentials and a keyring.
func sshHostBecome(t *testing.T, host string, vars map[string]any, become string, keyring map[string]string) (*module.Env, *sshtest.Server) {
	t.Helper()
	t.Setenv("SSH_AUTH_SOCK", "")
	dir := t.TempDir()
	key := sshtest.NewKey(t)
	srv := sshtest.NewServer(t, hostHandler(t, filepath.Join("testdata", host)), key.Signer.PublicKey())
	pool := transport.NewSSH(transport.SSHOptions{
		KnownHosts:    []string{srv.WriteKnownHosts(t, dir)},
		AgentSocket:   filepath.Join(dir, "no-agent"),
		IdentityFiles: []string{},
		Keyring: func(name string) (string, error) {
			if pw, ok := keyring[name]; ok {
				return pw, nil
			}
			return "", transport.ErrNoSecret
		},
	})
	t.Cleanup(func() { _ = pool.Close() })
	tg := inventory.Target{
		Name: host, Kind: inventory.KindHost, Platform: "linux", Transport: "ssh",
		Address: srv.Host, Port: srv.Port, User: "ops", Vars: vars,
		Credentials:       "file:" + key.WriteFile(t, dir, "id"),
		BecomeCredentials: become,
	}
	env := module.NewEnv(tg, transport.NewDialer(pool), nil)
	t.Cleanup(func() { _ = env.Close() })
	return env, srv
}

// get walks a dotted path through nested facts, with [name] or [index]
// selecting a list element.
func get(t *testing.T, data map[string]any, path string) any {
	t.Helper()
	var cur any = data
	for _, part := range splitPath(path) {
		sel := ""
		if i := strings.Index(part, "["); i >= 0 && strings.HasSuffix(part, "]") {
			part, sel = part[:i], part[i+1:len(part)-1]
		}
		m, ok := cur.(map[string]any)
		if !ok {
			t.Fatalf("%s: %q is not a map (%T)", path, part, cur)
		}
		cur, ok = m[part]
		if !ok {
			t.Fatalf("%s: no key %q (have %v)", path, part, keys(m))
		}
		if sel == "" {
			continue
		}
		list, ok := cur.([]map[string]any)
		if !ok {
			t.Fatalf("%s: %q is not a list of objects (%T)", path, part, cur)
		}
		found := false
		for i, el := range list {
			if el["name"] == sel || el["mountpoint"] == sel || el["dst"] == sel || strings.TrimSpace(sel) == itoa(i) {
				cur, found = el, true
				break
			}
		}
		if !found {
			t.Fatalf("%s: no element %q in %s", path, sel, part)
		}
	}
	return cur
}

// splitPath splits on dots outside brackets, so "a[bond0.100].mtu" is
// three parts.
func splitPath(p string) []string {
	var out []string
	depth, start := 0, 0
	for i, c := range p {
		switch c {
		case '[':
			depth++
		case ']':
			depth--
		case '.':
			if depth == 0 {
				out = append(out, p[start:i])
				start = i + 1
			}
		}
	}
	return append(out, p[start:])
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func want(t *testing.T, data map[string]any, path string, v any) {
	t.Helper()
	if got := get(t, data, path); !reflect.DeepEqual(got, v) {
		t.Errorf("%s = %#v, want %#v", path, got, v)
	}
}

// TestCollectRocky replays output recorded from a Rocky Linux 10 VM (the
// navdev lab host), as an unprivileged user without sudo.
func TestCollectRocky(t *testing.T) {
	env, srv := sshHost(t, "rocky10", nil)
	f, err := New().Collect(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	d := f.Data
	want(t, d, "hostname", "navdev")
	want(t, d, "os.family", "rhel")
	want(t, d, "os.id", "rocky")
	want(t, d, "os.version_id", "10.3")
	want(t, d, "packages", map[string]any{"manager": "rpm", "count": 610})
	want(t, d, "virtualization", "kvm")
	want(t, d, "selinux", "enforcing")
	want(t, d, "cpu.model", "Intel(R) Xeon(R) Gold 6138 CPU @ 2.00GHz")
	want(t, d, "time.ntp_synchronized", true)
	want(t, d, "services.system_state", "running")
	want(t, d, "services.failed", []string{})
	if n := get(t, d, "services.running").(int); n < 10 {
		t.Errorf("services.running = %d", n)
	}

	want(t, d, "block_devices[rlm-root].parent", "sda3")
	want(t, d, "block_devices[rlm-root].kname", "dm-0")
	want(t, d, "block_devices[sda].size_bytes", int64(274877906944))
	want(t, d, "filesystems[/].type", "xfs")
	want(t, d, "filesystems[/].used_pct", 4.6)
	want(t, d, "filesystems[/].readonly", false)
	for _, fs := range get(t, d, "filesystems").([]map[string]any) {
		if strings.HasPrefix(fs["mountpoint"].(string), "/run/credentials") || fs["type"] == "devtmpfs" {
			t.Errorf("pseudo filesystem kept: %v", fs)
		}
	}

	want(t, d, "users.accounts[john].uid", 1000)
	want(t, d, "users.accounts[john].login", true)
	want(t, d, "users.accounts[root].uid", 0)
	want(t, d, "users.admins", []string{"john"})
	want(t, d, "users.sessions[1].from", "10.0.10.76")

	want(t, d, "network.manager", "NetworkManager")
	want(t, d, "network.interfaces[ens18].mtu", 1500)
	want(t, d, "network.interfaces[ens18].kind", "ethernet")
	want(t, d, "network.interfaces[ens18].state", "up")
	want(t, d, "network.interfaces[ens18].addresses", []string{"10.0.10.87/24", "2001:db8:0:10:5054:ff:fe12:3456/64", "fe80::5054:ff:fe12:3456/64"})
	want(t, d, "network.interfaces[ens18].rx_dropped", uint64(67996))
	want(t, d, "network.interfaces[lo].kind", "loopback")
	want(t, d, "network.default_gateways", []string{"10.0.10.1 dev ens18"})
	want(t, d, "network.routes[1].metric", 100)
	want(t, d, "network.bonds", []map[string]any{})
	want(t, d, "network.vlans", []map[string]any{})
	want(t, d, "network.dns.nameservers", []string{"10.0.10.1"})
	want(t, d, "network.dns.search", []string{"local"})
	want(t, d, "network.listening[0].port", 22)
	want(t, d, "network.firewall", map[string]any{"backend": "firewalld", "active": true})

	// Without root, firewalld refuses to list rules: the section says why.
	un := d["unavailable"].(map[string]string)
	if msg := un["network.firewall.rules"]; !strings.Contains(msg, "Not Authorized") || !strings.Contains(msg, "vars.sudo") {
		t.Errorf("firewall rules unavailable = %q", msg)
	}
	if len(un) != 1 {
		t.Errorf("unavailable = %v, want only firewall rules", un)
	}
	if srv.Accepts() != 1 {
		t.Errorf("connections = %d, want 1", srv.Accepts())
	}
}

// TestCollectDebian replays a Debian 12 host with an LACP bond, VLANs on
// it, a bridge, systemd-resolved, ufw and a failed service.
func TestCollectDebian(t *testing.T) {
	env, _ := sshHost(t, "debian12", nil)
	f, err := New().Collect(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	d := f.Data
	want(t, d, "os.family", "debian")
	want(t, d, "os.codename", "bookworm")
	want(t, d, "packages", map[string]any{"manager": "dpkg-query", "count": 2187})
	want(t, d, "virtualization", "none")
	want(t, d, "cpu.threads_per_core", 2)
	want(t, d, "time.ntp_synchronized", false)
	want(t, d, "swap_total_kb", int64(1000444))
	if _, ok := d["selinux"]; ok {
		t.Error("selinux reported on Debian")
	}
	want(t, d, "services.system_state", "degraded")
	want(t, d, "services.failed", []string{"nginx"})
	want(t, d, "services.enabled", 10)

	want(t, d, "block_devices[nvme0n1].rotational", false)
	want(t, d, "block_devices[nvme0n1].transport", "nvme")
	want(t, d, "block_devices[nvme0n1p2].parent", "nvme0n1")
	want(t, d, "block_devices[sda].rotational", true)
	want(t, d, "filesystems[/].used_pct", 94.8)
	want(t, d, "filesystems[/srv].readonly", true)
	if _, ok := get(t, d, "filesystems[/boot/efi]").(map[string]any)["inodes"]; ok {
		t.Error("vfat reported inodes")
	}

	want(t, d, "users.accounts[ops].login", true)
	want(t, d, "users.accounts[backup-svc].login", false)
	want(t, d, "users.admins", []string{"deploy", "ops"})
	want(t, d, "users.admin_groups", []string{"sudo"})
	if n := get(t, d, "users.system_accounts").(int); n != 9 {
		t.Errorf("system_accounts = %d", n)
	}

	want(t, d, "network.manager", "ifupdown")
	want(t, d, "network.bonds[bond0].mode", "802.3ad")
	want(t, d, "network.bonds[bond0].miimon_ms", 100)
	want(t, d, "network.bonds[bond0].lacp_rate", "fast")
	want(t, d, "network.bonds[bond0].members", []map[string]any{
		{"name": "eno1", "carrier": true, "state": "active", "mii_status": "up", "link_failures": 0,
			"aggregated": true, "partner_system": "02:00:5e:10:00:99", "partner_key": 32769, "actor_key": 15},
		{"name": "eno2", "carrier": false, "state": "backup", "mii_status": "down", "link_failures": 3,
			"aggregated": false, "partner_system": "00:00:00:00:00:00", "partner_key": 1, "actor_key": 15},
	})
	want(t, d, "network.routing.daemon", "frr")
	rt := get(t, d, "network.routing").(map[string]any)
	if bgp := rt["bgp"].([]any); len(bgp) != 2 || bgp[0].(map[string]any)["prefixes_received"] != float64(42) || bgp[0].(map[string]any)["prefixes_sent"] != float64(3) {
		t.Errorf("bgp = %v", bgp)
	}
	if o := rt["ospf"].(map[string]any); len(o["neighbors"].([]any)) != 2 || len(o["interfaces"].([]any)) != 2 {
		t.Errorf("ospf = %v", o)
	}
	want(t, d, "network.vlans", []map[string]any{
		{"name": "bond0.100", "parent": "bond0", "id": 100, "protocol": "802.1Q"},
		{"name": "bond0.200", "parent": "bond0", "id": 200, "protocol": "802.1Q"},
	})
	want(t, d, "network.bridges", []map[string]any{{"name": "br0", "members": []string{"bond0.100"}, "stp": false, "vlan_filtering": false}})
	want(t, d, "network.interfaces[eno1].master", "bond0")
	want(t, d, "network.interfaces[eno1].speed_mbps", 1000)
	want(t, d, "network.interfaces[eno1].duplex", "full")
	want(t, d, "network.interfaces[eno1].altnames", []string{"enp0s31f6"})
	want(t, d, "network.interfaces[eno2].state", "down")
	want(t, d, "network.interfaces[eno2].rx_errors", uint64(42))
	want(t, d, "network.interfaces[bond0.100].mtu", 1500)
	want(t, d, "network.interfaces[bond0.100].master", "br0")
	want(t, d, "network.interfaces[br0].addresses", []string{"192.0.2.10/24", "2001:db8:100::10/64", "fe80::5054:ff:feaa:1/64"})
	want(t, d, "network.default_gateways", []string{"192.0.2.1 dev br0", "2001:db8:100::1 dev br0"})
	want(t, d, "network.routes[3].type", "blackhole")
	want(t, d, "network.dns.nameservers", []string{"127.0.0.53"})
	want(t, d, "network.dns.resolved.links", map[string]any{
		"bond0.200": []string{"172.16.200.1"},
		"br0":       []string{"192.0.2.1", "2001:db8:100::53"},
	})
	want(t, d, "network.listening[0]", map[string]any{"proto": "tcp", "address": "0.0.0.0", "port": 22})
	want(t, d, "network.listening[2]", map[string]any{"proto": "tcp", "address": "127.0.0.53%lo", "port": 53})
	want(t, d, "network.firewall", map[string]any{"backend": "ufw", "active": true})
	if msg := d["unavailable"].(map[string]string)["network.firewall.rules"]; !strings.Contains(msg, "need to be root") {
		t.Errorf("firewall rules unavailable = %q", msg)
	}
}

// TestCollectDebianSudo reads firewall rules and socket owners through
// sudo -n when vars.sudo is set.
func TestCollectDebianSudo(t *testing.T) {
	env, _ := sshHost(t, "debian12", map[string]any{"sudo": true})
	f, err := New().Collect(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	d := f.Data
	want(t, d, "network.firewall.rules.status", "active")
	want(t, d, "network.firewall.rules.default", "deny (incoming), allow (outgoing), deny (routed)")
	want(t, d, "network.firewall.rules.rules", []string{"22/tcp ALLOW IN 192.0.2.0/24", "443/tcp ALLOW IN Anywhere", "443/tcp (v6) ALLOW IN Anywhere (v6)"})
	want(t, d, "network.listening[5].process", "nginx")
	if _, ok := d["unavailable"]; ok {
		t.Errorf("unavailable = %v", d["unavailable"])
	}
}

func TestCheckHosts(t *testing.T) {
	for _, tc := range []struct {
		host string
		want map[string]module.Status
		msg  map[string]string
	}{
		{"rocky10", map[string]module.Status{
			"linux.load": module.StatusPass, "linux.memory": module.StatusPass,
			"linux.filesystems": module.StatusPass, "linux.services": module.StatusPass,
			"linux.bgp": module.StatusSkip, "linux.ospf": module.StatusSkip, "linux.bonds": module.StatusSkip,
			"linux.default-route": module.StatusPass, "linux.addresses": module.StatusPass, "linux.links": module.StatusPass,
			"linux.mtu": module.StatusPass, "linux.if-errors": module.StatusPass, "linux.dns": module.StatusWarn,
			"linux.hostname": module.StatusPass, "linux.rp-filter": module.StatusPass, "linux.ip-forwarding": module.StatusPass,
			"linux.nm-drift": module.StatusPass,
			"linux.ntp":      module.StatusPass, "linux.ntp-sources": module.StatusPass, "linux.ntp-servers": module.StatusSkip,
		}, map[string]string{
			"linux.ntp":           "chrony synchronized to 10.0.10.1, stratum 3, offset -1µs",
			"linux.ntp-sources":   "1 of 1 sources reachable, following 10.0.10.1",
			"linux.default-route": "default via 10.0.10.1 dev ens18",
			"linux.if-errors":     "errors under 0.1% of packets on 2 interface(s), none rising over 2s",
			"linux.dns":           `search domain "local" is under .local, which is reserved for mDNS (RFC 6762); unicast DNS lookups in it are unreliable`,
			"linux.hostname":      "navdev resolves to 2001:db8:0:10:5054:ff:fe12:3456, 10.0.10.87",
			"linux.nm-drift":      "1 device(s) match their NetworkManager profiles",
		}},
		{"debian12", map[string]module.Status{
			"linux.load": module.StatusPass, "linux.memory": module.StatusPass,
			"linux.filesystems": module.StatusWarn, "linux.services": module.StatusWarn,
			"linux.bgp": module.StatusFail, "linux.ospf": module.StatusFail, "linux.bonds": module.StatusWarn,
			"linux.default-route": module.StatusPass, "linux.addresses": module.StatusPass, "linux.links": module.StatusPass,
			"linux.mtu": module.StatusPass, "linux.if-errors": module.StatusWarn, "linux.dns": module.StatusWarn,
			"linux.hostname": module.StatusWarn, "linux.rp-filter": module.StatusWarn, "linux.ip-forwarding": module.StatusPass,
			"linux.ntp": module.StatusFail, "linux.ntp-sources": module.StatusFail, "linux.ntp-servers": module.StatusSkip,
		}, map[string]string{
			"linux.ntp":           "systemd-timesyncd is not synchronized: no source is reachable",
			"linux.ntp-sources":   "none of 1 sources reachable: ntp.example.com (192.0.2.123)",
			"linux.links":         "4 configured interface(s) up with link",
			"linux.mtu":           "MTUs consistent (1500, 9000)",
			"linux.if-errors":     "eno2: 80.77% of packets had errors (42 rx, 0 tx, 42 CRC); eno2: errors rising, +3 in 2s",
			"linux.dns":           "DNS server not answering: 2001:db8:100::53",
			"linux.hostname":      "edge-1.lab.example resolves only to 127.0.1.1; cluster and RPC software will advertise loopback (fix /etc/hosts or DNS)",
			"linux.rp-filter":     "multi-homed (bond0.200, br0) with strict rp_filter on bond0.200, br0 and no policy routing: traffic arriving on an interface the routes would not use is dropped (set rp_filter 2, or add source-based rules)",
			"linux.ip-forwarding": "IPv4 forwarding on, expected with frr",
			"linux.filesystems":   "/ 95% space used",
			"linux.services":      "1 failed: nginx",
			"linux.bgp":           "1 of 2 BGP sessions down: edge-2 (192.0.2.2) active",
			"linux.ospf":          "OSPF neighbours not Full: 192.0.2.2 on br0 exstart",
			"linux.bonds":         "bond0 member eno2 link down",
		}},
	} {
		t.Run(tc.host, func(t *testing.T) {
			env, _ := sshHost(t, tc.host, nil)
			checks, err := New().Check(context.Background(), env)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range checks {
				if c.Status != tc.want[c.ID] {
					t.Errorf("%s = %s, want %s: %s", c.ID, c.Status, tc.want[c.ID], c.Message)
				}
				if m, ok := tc.msg[c.ID]; ok && c.Message != m {
					t.Errorf("%s message = %q", c.ID, c.Message)
				}
			}
		})
	}
}

func TestCheckFilesystemThresholds(t *testing.T) {
	env, _ := sshHost(t, "debian12", map[string]any{"fs_warn_pct": 30.0, "fs_fail_pct": 90.0})
	checks, err := New().Check(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range checks {
		if c.ID != "linux.filesystems" {
			continue
		}
		if c.Status != module.StatusFail || c.Message != "/ 95% space used; /srv 32% space used" {
			t.Errorf("%s = %s: %s", c.ID, c.Status, c.Message)
		}
		if c.Details["worst_mountpoint"] != "/" {
			t.Errorf("details = %v", c.Details)
		}
	}
}

// TestCollectRockySudo replays navdev with passwordless sudo: firewalld
// lists its rules and ss names every socket's owner.
func TestCollectRockySudo(t *testing.T) {
	env, _ := sshHost(t, "rocky10", map[string]any{"sudo": true})
	f, err := New().Collect(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	d := f.Data
	want(t, d, "network.firewall.rules.zone", "public")
	want(t, d, "network.firewall.rules.interfaces", []string{"ens18"})
	want(t, d, "network.firewall.rules.services", []string{"cockpit", "dhcpv6-client", "ssh"})
	want(t, d, "network.firewall.rules.masquerade", false)
	want(t, d, "network.listening[0].process", "sshd")
	want(t, d, "network.listening[2].process", "chronyd")
	if _, ok := d["unavailable"]; ok {
		t.Errorf("unavailable = %v", d["unavailable"])
	}
}

// TestCollectRockySudoPassword reads root-only facts through a sudo that
// wants a password, taken from the keyring. become_credentials alone turns
// sudo on.
func TestCollectRockySudoPassword(t *testing.T) {
	env, _ := sshHostBecome(t, "rocky10", nil, "keyring:navdev-root", map[string]string{"navdev-root": fixtureSudoPassword})
	f, err := New().Collect(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	want(t, f.Data, "network.firewall.rules.zone", "public")
	want(t, f.Data, "network.listening[2].process", "chronyd")
	if _, ok := f.Data["unavailable"]; ok {
		t.Errorf("unavailable = %v", f.Data["unavailable"])
	}
}

func TestCollectRockyWrongSudoPassword(t *testing.T) {
	env, _ := sshHostBecome(t, "rocky10", nil, "keyring:navdev-root", map[string]string{"navdev-root": "wrong"})
	f, err := New().Collect(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	un := f.Data["unavailable"].(map[string]string)
	for _, k := range []string{"network.firewall.rules", "network.listening"} {
		if !strings.Contains(un[k], "sudo password rejected") || strings.Contains(un[k], "wrong") {
			t.Errorf("%s = %q", k, un[k])
		}
	}
	if len(un) != 2 {
		t.Errorf("unavailable = %v", un)
	}
}

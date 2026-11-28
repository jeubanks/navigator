package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/jeubanks/navigator/modules/linux"
	"github.com/jeubanks/navigator/pkg/discovery"
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/transport/sshtest"
)

// fakeSweepEnv keeps the sweep off the real ARP table, DNS, gateway and
// local addresses: 127.0.0.1 is not "this machine" here, so it can stand
// in for a host on the LAN.
func fakeSweepEnv(t *testing.T, nets []discovery.LocalNet) {
	t.Helper()
	ln, gw, la, hk := sweepLocalNets, sweepGateway, sweepLocalAddr, sweepHooks
	t.Cleanup(func() { sweepLocalNets, sweepGateway, sweepLocalAddr, sweepHooks = ln, gw, la, hk })
	sweepLocalNets = func() ([]discovery.LocalNet, error) { return nets, nil }
	sweepGateway = func(context.Context) netip.Addr { return netip.Addr{} }
	sweepLocalAddr = func() map[netip.Addr]bool { return nil }
	sweepHooks = func(o *discovery.Options) {
		o.Neighbors = func(context.Context) ([]discovery.NeighborEntry, error) {
			return []discovery.NeighborEntry{{IP: netip.MustParseAddr("127.0.0.1"), MAC: "02:00:00:00:00:31", Interface: "lo0"}}, nil
		}
		o.LookupPTR = func(context.Context, string) ([]string, error) { return []string{"dev-31.lab."}, nil }
		o.Timing.Timeout = 300e6
	}
}

// sweptLinux is a Linux host with an OpenSSH greeting, as a sweep sees it.
func sweptLinux(t *testing.T, key sshtest.Key) *sshtest.Server {
	t.Helper()
	return sshtest.NewServerWithOptions(t, sshtest.Commands(map[string]string{
		linux.CmdHostname: "dev-31\n",
		linux.CmdAddrs:    `[{"ifindex":2,"ifname":"eth0","flags":["UP","LOWER_UP"],"mtu":1500,"operstate":"UP","link_type":"ether","address":"02:00:00:00:00:31","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"global"}]}]`,
	}), sshtest.Options{AuthorizedKeys: []ssh.PublicKey{key.Signer.PublicKey()}, ServerVersion: "SSH-2.0-OpenSSH_9.9"})
}

// TestDiscoverSweepNoInventory starts from nothing: no navigator.yaml, a
// sweep of one address finds an OpenSSH host, nav proposes it as Linux
// without logging in, and --write starts a full navigator.yaml.
func TestDiscoverSweepNoInventory(t *testing.T) {
	t.Setenv("NAVIGATOR_STATE_DIR", t.TempDir())
	t.Setenv("NAVIGATOR_INVENTORY", "")
	dir := t.TempDir()
	t.Chdir(dir)
	fakeSweepEnv(t, nil)
	key := sshtest.NewKey(t)
	srv := sweptLinux(t, key)

	out, err := run(t, "discover", "--range", "127.0.0.1", "--ports", fmt.Sprint(srv.Port), "--no-mndp", "--timing", "aggressive", "--write", "--yes", "-o", "json")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var rep discoverReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if rep.Sweep == nil || rep.Sweep.Hosts != 1 || rep.Sweep.Addresses != 1 || len(rep.Mapped) != 0 {
		t.Fatalf("sweep = %+v, mapped %+v", rep.Sweep, rep.Mapped)
	}
	if len(rep.Proposals) != 1 {
		t.Fatalf("proposals = %+v", rep.Proposals)
	}
	p := rep.Proposals[0]
	if p.Mapped || p.Target.Name != "dev-31" || p.Target.Platform != "linux" || p.Target.Port != srv.Port || p.Target.Credentials != "" ||
		!strings.Contains(p.Reason, "no discovery.credentials") || p.Target.Labels["discovered.by"] != "sweep" {
		t.Errorf("proposal = %+v", p)
	}
	if srv.Execs() != 0 {
		t.Errorf("nav ran %d commands on a host it had no credentials for", srv.Execs())
	}
	if rep.Created != "navigator.yaml" || rep.Written != 1 {
		t.Errorf("created %q, written %d", rep.Created, rep.Written)
	}
	b, err := os.ReadFile(filepath.Join(dir, "navigator.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inventory.Parse(b)
	if err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	if len(inv.Targets) != 1 || inv.Targets[0].Name != "dev-31" || inv.Targets[0].Port != srv.Port ||
		strings.Join(inv.Discovery.Networks["default"].Scope, ",") != "127.0.0.1/32" {
		t.Errorf("written inventory = %+v", inv)
	}
	for _, opt := range []string{"# ranges: [127.0.0.1]", "# credentials:", "snmp_version", "OpenSSH greeting"} {
		if !strings.Contains(string(b), opt) {
			t.Errorf("navigator.yaml lacks %q", opt)
		}
	}

	// The map has the host from the sweep, with its evidence.
	out, err = run(t, "map", "-o", "json")
	if err != nil || !strings.Contains(out, `"source": "sweep"`) || !strings.Contains(out, "dev-31") {
		t.Errorf("map: %v\n%s", err, out)
	}

	// Now there is an inventory: discover maps nothing (dev-31 has no
	// credentials), and a second --write adds nothing.
	out, err = run(t, "discover", "--range", "127.0.0.1", "--ports", fmt.Sprint(srv.Port), "--no-mndp", "--timing", "aggressive", "--write", "--yes", "-o", "json")
	if err == nil {
		_ = json.Unmarshal([]byte(out), &rep)
	}
	if b2, _ := os.ReadFile(filepath.Join(dir, "navigator.yaml")); string(b2) != string(b) {
		t.Errorf("second run changed the file:\n%s", b2)
	}
}

// TestDiscoverSweepLogsIn maps a swept host with a discovery credential,
// and with no credential for its platform never logs in.
func TestDiscoverSweepLogsIn(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	t.Setenv("NAVIGATOR_STATE_DIR", t.TempDir())
	fakeSweepEnv(t, []discovery.LocalNet{{Interface: "lo0", Addr: netip.MustParseAddr("127.0.0.1"), Prefix: netip.MustParsePrefix("127.0.0.0/30")}})
	dir := t.TempDir()
	key := sshtest.NewKey(t)
	srv := sweptLinux(t, key)
	kh := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(kh, []byte(srv.KnownHostsLine()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	inv := filepath.Join(dir, "navigator.yaml")
	body := fmt.Sprintf(`defaults:
  transport: ssh
  user: ops
  ssh:
    known_hosts: [%q]
    connect_timeout: 2s
targets:
discovery:
  networks:
    lab:
      ranges: [127.0.0.1]
      timing: aggressive
  credentials:
    linux: ["file:%s"]
`, kh, filepath.ToSlash(key.WriteFile(t, dir, "id")))
	if err := os.WriteFile(inv, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := run(t, "discover", "-i", inv, "--network", "lab", "--ports", fmt.Sprint(srv.Port), "--no-mndp", "-o", "json")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var rep discoverReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Mapped) != 1 || !rep.Mapped[0].New || rep.Mapped[0].Name != "dev-31" {
		t.Errorf("mapped = %+v", rep.Mapped)
	}
	if len(rep.Proposals) != 1 || !rep.Proposals[0].Mapped || rep.Proposals[0].Target.User != "ops" || rep.Proposals[0].Target.Port != srv.Port {
		t.Errorf("proposals = %+v", rep.Proposals)
	}
	if srv.Execs() == 0 {
		t.Error("nav did not map the host")
	}

	// nav scan lists the same host and never logs in.
	before := srv.Execs()
	out, err = run(t, "scan", "-i", inv, "127.0.0.1", "--ports", fmt.Sprint(srv.Port), "--no-mndp", "--timing", "aggressive", "-o", "json")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var res discovery.Result
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Hosts) != 1 || res.Hosts[0].Platform != "linux" || res.Hosts[0].MAC != "02:00:00:00:00:31" || res.Hosts[0].SSHBanner != "SSH-2.0-OpenSSH_9.9" {
		t.Errorf("scan = %+v", res.Hosts)
	}
	if srv.Execs() != before {
		t.Error("nav scan ran commands")
	}
	if _, err := run(t, "scan", "10.0.0.0/8"); err == nil || !strings.Contains(err.Error(), "wider than a /16") {
		t.Errorf("scan of a /8: %v", err)
	}
	if _, err := run(t, "scan", "10.0.0.0/18", "--no-mndp"); err == nil || !strings.Contains(err.Error(), "sweep not started") {
		t.Errorf("big scan without --yes: %v", err)
	}
}

// TestDiscoverNoInventoryTwoNetworks refuses to guess which network to
// sweep when this machine is on more than one, and sweeps the only one
// otherwise.
func TestDiscoverNoInventoryTwoNetworks(t *testing.T) {
	t.Setenv("NAVIGATOR_STATE_DIR", t.TempDir())
	t.Setenv("NAVIGATOR_INVENTORY", "")
	t.Chdir(t.TempDir())
	fakeSweepEnv(t, []discovery.LocalNet{
		{Interface: "en0", Prefix: netip.MustParsePrefix("10.0.10.0/24")},
		{Interface: "en1", Prefix: netip.MustParsePrefix("10.0.10.0/24")},
		{Interface: "en7", Prefix: netip.MustParsePrefix("192.168.88.0/24")},
	})
	_, err := run(t, "discover", "--no-mndp")
	if err == nil || !strings.Contains(err.Error(), "on 2 networks") || !strings.Contains(err.Error(), "--range 192.168.88.0/24   (or --range auto:en7)") {
		t.Fatalf("two networks: %v", err)
	}

	key := sshtest.NewKey(t)
	srv := sweptLinux(t, key)
	fakeSweepEnv(t, []discovery.LocalNet{{Interface: "lo0", Prefix: netip.MustParsePrefix("127.0.0.0/31")}})
	out, err := run(t, "discover", "--no-mndp", "--ports", fmt.Sprint(srv.Port), "--timing", "aggressive", "-o", "json")
	if err != nil {
		t.Fatalf("one network: %v\n%s", err, out)
	}
	var rep discoverReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil || rep.Sweep == nil || rep.Sweep.Addresses != 2 || len(rep.Proposals) != 1 {
		t.Errorf("one network: %v %+v %+v", err, rep.Sweep, rep.Proposals)
	}
}

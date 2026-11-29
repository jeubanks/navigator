package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/modules/linux"
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/transport/sshtest"
)

// linuxHost serves one Linux host's map commands. lldp is its lldpctl
// output (empty for no lldpd).
func linuxHost(t *testing.T, key sshtest.Key, name, ip, mac, lldp string) *sshtest.Server {
	t.Helper()
	cmds := map[string]string{
		linux.CmdHostname: name + "\n",
		linux.CmdAddrs: fmt.Sprintf(`[{"ifindex":2,"ifname":"eth0","flags":["UP","LOWER_UP"],"mtu":1500,"operstate":"UP","link_type":"ether","address":%q,"addr_info":[{"family":"inet","local":%q,"prefixlen":24,"scope":"global"}]}]`,
			mac, ip),
		linux.CmdRoutes4: `[{"dst":"default","gateway":"10.0.0.1","dev":"eth0"}]`,
	}
	if lldp != "" {
		cmds[linux.CmdLLDP] = lldp
	}
	return sshtest.NewServer(t, sshtest.Commands(cmds), key.Signer.PublicKey())
}

func lldpNeighbor(name, descr, ip, port, caps string) string {
	return fmt.Sprintf(`{"lldp":[{"interface":[{"name":"eth0","via":"LLDP","chassis":[{"name":[{"value":%q}],"descr":[{"value":%q}],"mgmt-ip":[{"value":%q}],"capability":[{"type":%q,"enabled":true}]}],"port":[{"id":[{"type":"ifname","value":%q}]}]}]}]}`,
		name, descr, ip, caps, port)
}

// TestDiscover crawls from web-1 to web-2 (an inventory target web-1
// hears over LLDP), proposes the MikroTik switch web-2 hears, leaves a
// neighbour outside the scope alone, saves the map and writes the
// proposal into the inventory.
func TestDiscover(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	t.Setenv("NAVIGATOR_STATE_DIR", t.TempDir())
	dir := t.TempDir()
	key := sshtest.NewKey(t)
	web1 := linuxHost(t, key, "web-1", "10.0.0.10", "02:00:00:00:00:10", lldpNeighbor("web-2", "Rocky Linux 10 Linux 6.12", "10.0.0.11", "eth0", "Station"))
	web2 := linuxHost(t, key, "web-2", "10.0.0.11", "02:00:00:00:00:11",
		`{"lldp":[{"interface":[`+
			`{"name":"eth0","via":"LLDP","chassis":[{"name":[{"value":"sw-core"}],"descr":[{"value":"MikroTik RouterOS 7.16 CRS326"}],"mgmt-ip":[{"value":"10.0.0.2"}],"capability":[{"type":"Bridge","enabled":true}]}],"port":[{"id":[{"type":"ifname","value":"ether3"}]}]},`+
			`{"name":"eth1","via":"LLDP","chassis":[{"name":[{"value":"far-sw"}],"descr":[{"value":"MikroTik RouterOS 7.16"}],"mgmt-ip":[{"value":"192.168.5.1"}],"capability":[{"type":"Bridge","enabled":true}]}],"port":[{"id":[{"type":"ifname","value":"ether1"}]}]}]}]}`)
	kh := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(kh, []byte(web1.KnownHostsLine()+"\n"+web2.KnownHostsLine()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	inv := filepath.Join(dir, "navigator.yaml")
	body := fmt.Sprintf(`# Test inventory.
defaults:
  transport: ssh
  user: ops
  ssh:
    known_hosts: [%q]
    connect_timeout: 2s

targets:
  - name: web-1
    kind: host                 # aligned comment
    platform: linux
    address: %s
    port: %d
    credentials: "file:%[6]s"
  - name: web-2
    kind: host
    platform: linux
    address: %[4]s
    port: %[5]d
    credentials: "file:%[6]s"

discovery:
  ignore: [10.0.0.250]
`, kh,
		web1.Host, web1.Port, web2.Host, web2.Port, filepath.ToSlash(key.WriteFile(t, dir, "id")))
	if err := os.WriteFile(inv, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := run(t, "discover", "-i", inv, "-t", "web-1", "--network", "lab", "-o", "json")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var rep discoverReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(rep.Mapped) != 2 || rep.Mapped[1].Name != "web-2" || rep.Mapped[1].Round != 1 {
		t.Errorf("mapped = %+v", rep.Mapped)
	}
	if strings.Join(rep.Scope, ",") != "10.0.0.0/24" || rep.OutOfScope != 1 {
		t.Errorf("scope %v, %d out of scope", rep.Scope, rep.OutOfScope)
	}
	var names []string
	for _, p := range rep.Proposals {
		names = append(names, p.Target.Name+"="+p.Target.Address+"/"+p.Target.Platform)
	}
	// far-sw is a proposal too, but outside the scope nav never contacted it.
	if strings.Join(names, " ") != "sw-core=10.0.0.2/routeros far-sw=192.168.5.1/routeros" {
		t.Errorf("proposals = %v", names)
	}
	if rep.Snapshot == "" || rep.Devices < 3 {
		t.Errorf("snapshot %q, %d devices", rep.Snapshot, rep.Devices)
	}

	// nav map now draws the saved snapshot without contacting anything.
	out, err = run(t, "map", "-i", inv, "--network", "lab", "links")
	if err != nil || !strings.Contains(out, "sw-core") {
		t.Errorf("map links from snapshot: %v\n%s", err, out)
	}
	out, err = run(t, "map", "check", "-i", inv, "--network", "lab")
	if err != nil || !strings.Contains(out, "topology.loop") || !strings.Contains(out, "map:lab") {
		t.Errorf("map check: %v\n%s", err, out)
	}

	// --write without an answer writes nothing; with "y" it adds sw-core
	// and far-sw and leaves the rest of the file alone.
	if _, err := runStdin(t, "", "discover", "-i", inv, "-t", "web-1", "--network", "lab", "--write"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(inv); string(b) != body {
		t.Fatalf("written without confirmation:\n%s", b)
	}
	out, err = runStdin(t, "y\n", "discover", "-i", inv, "-t", "web-1", "--network", "lab", "--write")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	b, err := os.ReadFile(inv)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(b), strings.Split(body, "\ndiscovery:")[0]) || !strings.HasSuffix(string(b), "discovery:\n  ignore: [10.0.0.250]\n") {
		t.Errorf("rest of the file changed:\n%s", b)
	}
	got, err := inventory.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Targets) != 4 || got.Targets[2].Name != "sw-core" || got.Targets[2].Labels["discovered.by"] != "web-2" ||
		got.Targets[2].Labels["site"] != "lab" || !got.Targets[2].InGroup("discovered") || got.Targets[2].Kind != inventory.KindSwitch {
		t.Errorf("targets = %+v", got.Targets)
	}
	if !strings.Contains(out, "added 2 target(s)") {
		t.Errorf("output:\n%s", out)
	}
	// Running again proposes nothing new: they are in the inventory now.
	out, err = run(t, "discover", "-i", inv, "-t", "web-1", "--network", "lab", "--depth", "1", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil || len(rep.Proposals) != 0 {
		t.Errorf("second run: %v %+v", err, rep.Proposals)
	}
}

// TestDiscoverLogsInWithDiscoveryCredentials maps a neighbour that is not
// in the inventory with the second discovery credential, after the first
// fails, and proposes it with the credential that worked. nav check then
// includes the topology checks from the saved snapshot.
func TestDiscoverLogsInWithDiscoveryCredentials(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	t.Setenv("NAVIGATOR_STATE_DIR", t.TempDir())
	dir := t.TempDir()
	key := sshtest.NewKey(t)
	web3 := linuxHost(t, key, "web-3", "10.0.0.12", "02:00:00:00:00:12", "")
	web1 := linuxHost(t, key, "web-1", "10.0.0.10", "02:00:00:00:00:10", lldpNeighbor("web-3", "Debian GNU/Linux 13 Linux 6.12", web3.Host, "eth0", "Station"))
	// web-1 is reached as "localhost", so web-3's 127.0.0.1 is not taken
	// for web-1's address.
	kh := filepath.Join(dir, "known_hosts")
	line1 := strings.Replace(web1.KnownHostsLine(), "["+web1.Host+"]", "[localhost]", 1)
	if err := os.WriteFile(kh, []byte(line1+"\n"+web3.KnownHostsLine()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.ToSlash(key.WriteFile(t, dir, "id"))
	inv := filepath.Join(dir, "navigator.yaml")
	body := fmt.Sprintf(`defaults:
  transport: ssh
  user: ops
  ssh:
    known_hosts: [%q]
    connect_timeout: 2s
    port: %d
targets:
  - name: web-1
    kind: host
    platform: linux
    address: localhost
    port: %d
    credentials: "file:%s"
discovery:
  credentials:
    linux: ["file:%s/missing-key", {user: ops, credentials: "file:%[4]s"}]
`, kh, web3.Port, web1.Port, keyFile, filepath.ToSlash(dir))
	if err := os.WriteFile(inv, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := run(t, "discover", "-i", inv, "--scope", "127.0.0.0/8", "-o", "json")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var rep discoverReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Mapped) != 2 || rep.Mapped[1].Name != "web-3" || !rep.Mapped[1].New {
		t.Errorf("mapped = %+v", rep.Mapped)
	}
	if len(rep.Proposals) != 1 || !rep.Proposals[0].Mapped || rep.Proposals[0].Target.Credentials != "file:"+keyFile ||
		rep.Proposals[0].Target.Platform != "linux" || rep.Proposals[0].Target.Kind != inventory.KindHost {
		t.Errorf("proposals = %+v", rep.Proposals)
	}

	out, err = run(t, "check", "-i", inv, "-o", "json")
	if err != nil && !strings.Contains(fmt.Sprint(err), "exit") {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"module": "topology"`) || !strings.Contains(out, "topology.loop") {
		t.Errorf("nav check lacks topology checks:\n%s", out)
	}
	out, _ = run(t, "check", "-i", inv, "--no-topology", "-o", "json")
	if strings.Contains(out, "topology.loop") {
		t.Errorf("--no-topology still ran them")
	}
}

// TestDiscoverWithAccessProfile logs in to a new Linux neighbour with the
// linux access profile (discover: true), writes it without repeating the
// profile's login, and nav inventory show says where each value of the
// seed came from.
func TestDiscoverWithAccessProfile(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	t.Setenv("NAVIGATOR_STATE_DIR", t.TempDir())
	dir := t.TempDir()
	key := sshtest.NewKey(t)
	web3 := linuxHost(t, key, "web-3", "10.0.0.12", "02:00:00:00:00:12", "")
	web1 := linuxHost(t, key, "web-1", "10.0.0.10", "02:00:00:00:00:10", lldpNeighbor("web-3", "Debian GNU/Linux 13 Linux 6.12", web3.Host, "eth0", "Station"))
	kh := filepath.Join(dir, "known_hosts")
	line1 := strings.Replace(web1.KnownHostsLine(), "["+web1.Host+"]", "[localhost]", 1)
	if err := os.WriteFile(kh, []byte(line1+"\n"+web3.KnownHostsLine()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.ToSlash(key.WriteFile(t, dir, "id"))
	inv := filepath.Join(dir, "navigator.yaml")
	body := fmt.Sprintf(`defaults:
  transport: ssh
  user: admin
  ssh:
    known_hosts: [%q]
    connect_timeout: 2s
    port: %d
access:
  linux:
    match: {platform: linux}
    discover: true
    user: ops
    credentials: "file:%s"
targets:
  - name: web-1
    kind: host
    platform: linux
    address: localhost
    port: %d
`, kh, web3.Port, keyFile, web1.Port)
	if err := os.WriteFile(inv, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := run(t, "inventory", "show", "-i", inv, "web-1", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	var vals []targetValue
	if err := json.Unmarshal([]byte(out), &vals); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	from := map[string]string{}
	for _, v := range vals {
		from[v.Field] = fmt.Sprint(v.Value) + " <- " + v.From
	}
	if from["user"] != "ops <- access linux (platform linux)" || from["transport"] != "ssh <- defaults" || !strings.HasSuffix(from["port"], "<- target") {
		t.Errorf("show = %v", from)
	}
	out, err = run(t, "inventory", "access", "-i", inv)
	if err != nil || !strings.Contains(out, "platform linux") || !strings.Contains(out, "web-1") {
		t.Errorf("inventory access: %v\n%s", err, out)
	}

	out, err = run(t, "discover", "-i", inv, "--scope", "127.0.0.0/8", "--write", "--yes")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "mapped with access linux") {
		t.Errorf("output:\n%s", out)
	}
	b, _ := os.ReadFile(inv)
	added := strings.SplitN(string(b), "- name: web-3", 2)
	if len(added) != 2 {
		t.Fatalf("web-3 not written:\n%s", b)
	}
	if strings.Contains(added[1], "user:") || strings.Contains(added[1], "\n    credentials:") || strings.Contains(added[1], "access:") ||
		!strings.Contains(added[1], "# credentials: from access linux (platform linux)") {
		t.Errorf("written entry repeats the profile:\n%s", added[1])
	}
	got, err := inventory.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if w := got.Targets[1]; w.User != "ops" || w.Credentials != "file:"+keyFile {
		t.Errorf("web-3 resolves to %+v", w)
	}
}

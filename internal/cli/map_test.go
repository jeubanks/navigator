package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/modules/linux"
	"github.com/jeubanks/navigator/pkg/transport/sshtest"
)

// TestMap maps a Linux host over SSH, saves the snapshot and draws it again
// from disk in every format.
func TestMap(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	t.Setenv("NAVIGATOR_STATE_DIR", t.TempDir())
	dir := t.TempDir()
	key := sshtest.NewKey(t)
	srv := sshtest.NewServer(t, sshtest.Commands(map[string]string{
		linux.CmdHostname: "web-1\n",
		linux.CmdAddrs:    `[{"ifindex":2,"ifname":"eth0","flags":["UP","LOWER_UP"],"mtu":1500,"operstate":"UP","link_type":"ether","address":"02:00:00:00:00:10","addr_info":[{"family":"inet","local":"10.0.0.10","prefixlen":24,"scope":"global"}]}]`,
		linux.CmdNeigh:    `[{"dst":"10.0.0.1","dev":"eth0","lladdr":"02:00:00:00:00:01","state":["REACHABLE"]}]`,
		linux.CmdRoutes4:  `[{"dst":"default","gateway":"10.0.0.1","dev":"eth0"}]`,
		linux.CmdLLDP:     `{"lldp":[{"interface":[{"name":"eth0","via":"LLDP","chassis":[{"id":[{"type":"mac","value":"02:00:00:00:00:01"}],"name":[{"value":"sw1"}],"mgmt-ip":[{"value":"10.0.0.1"}],"capability":[{"type":"Bridge","enabled":true}]}],"port":[{"id":[{"type":"ifname","value":"ether7"}]}]}]}]}`,
	}), key.Signer.PublicKey())
	inv := filepath.Join(dir, "inv.yaml")
	body := fmt.Sprintf(`defaults:
  transport: ssh
  user: ops
  ssh:
    known_hosts: [%q]
    connect_timeout: 2s
targets:
  - name: web-1
    kind: host
    platform: linux
    address: %s
    port: %d
    credentials: "file:%s"
  - name: k8s
    kind: cluster
    platform: kubernetes
    transport: kubeconfig
`, srv.WriteKnownHosts(t, dir), srv.Host, srv.Port, filepath.ToSlash(key.WriteFile(t, dir, "id")))
	if err := os.WriteFile(inv, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := run(t, "map", "-i", inv, "--save", "--network", "lab")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"lab: 2 devices, 1 links (0 confirmed, 1 reported", "sw1", "[ether7] -- [eth0] web-1", "no module can map k8s"} {
		if !strings.Contains(out, want) {
			t.Errorf("text output lacks %q:\n%s", want, out)
		}
	}

	out, err = run(t, "map", "--from", "latest", "--network", "lab", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	var snap struct {
		Schema string `json:"schema"`
		Root   string `json:"root"`
	}
	if err := json.Unmarshal([]byte(out), &snap); err != nil || snap.Schema != "nav.topology/v1" || snap.Root != "sw1" {
		t.Errorf("json: %v %+v\n%s", err, snap, out)
	}
	for format, want := range map[string]string{
		"dot":     `"web-1" -- "sw1" [taillabel="eth0", headlabel="ether7", color=gray40];`,
		"mermaid": `n_web_1 ---|"eth0 ⇄ ether7"| n_sw1`,
		"csv":     "web-1,eth0,sw1,ether7,router,02:00:00:00:00:01,10.0.0.1,physical,reported,,lldp,",
		"table":   "web-1   eth0  sw1   ether7",
		"yaml":    "schema: nav.topology/v1",
	} {
		out, err := run(t, "map", "--from", "latest", "--network", "lab", "-o", format)
		if err != nil || !strings.Contains(out, want) {
			t.Errorf("-o %s: %v, lacks %q:\n%s", format, err, want, out)
		}
	}
	out, err = run(t, "map", "links", "--from", "latest", "--network", "lab", "--root", "web-1")
	if err != nil || !strings.HasPrefix(out, "DEVICE") {
		t.Errorf("links: %v\n%s", err, out)
	}
	if _, err := run(t, "map", "--from", "latest", "--network", "other"); err == nil || !strings.Contains(err.Error(), "no saved snapshot") {
		t.Errorf("missing snapshot: %v", err)
	}
	if _, err := run(t, "map", "--from", "latest", "--network", "lab", "-o", "svg"); err == nil || !strings.Contains(err.Error(), "dot, mermaid") {
		t.Errorf("bad format: %v", err)
	}
	if _, err := run(t, "collect", "-i", inv, "-o", "dot"); err == nil {
		t.Error("collect accepted -o dot")
	}
}

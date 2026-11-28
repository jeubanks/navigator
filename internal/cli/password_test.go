package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/modules/linux"
	"github.com/jeubanks/navigator/pkg/transport/sshtest"
)

// passwordInventory writes an inventory for a server that accepts only the
// password "s3cret" for user ops.
func passwordInventory(t *testing.T, credentials string) (string, *sshtest.Server) {
	t.Helper()
	t.Setenv("SSH_AUTH_SOCK", "")
	dir := t.TempDir()
	srv := sshtest.NewServerWithOptions(t, sshtest.Commands(map[string]string{
		linux.CmdHostname: "web-1\n",
		linux.CmdUname:    "Linux 6.8.0 x86_64\n",
		linux.CmdNproc:    "4\n",
		linux.CmdLoadavg:  "0.10 0.20 0.30 1/100 1234\n",
		linux.CmdMeminfo:  "MemTotal: 1000 kB\nMemAvailable: 800 kB\n",
		linux.CmdUptime:   "100.0 50.0\n",
	}), sshtest.Options{Passwords: map[string]string{"ops": "s3cret"}})
	inv := filepath.Join(dir, "inv.yaml")
	cred := ""
	if credentials != "" {
		cred = "    credentials: " + credentials + "\n"
	}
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
%s  - name: web-1-again
    kind: host
    platform: linux
    address: %s
    port: %d
%s`, srv.WriteKnownHosts(t, dir), srv.Host, srv.Port, cred, srv.Host, srv.Port, cred)
	if err := os.WriteFile(inv, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return inv, srv
}

func stubPassword(t *testing.T, answers ...string) *[]string {
	t.Helper()
	var prompts []string
	old := readPassword
	readPassword = func(_ io.Writer, prompt string) (string, error) {
		prompts = append(prompts, prompt)
		if len(answers) == 0 {
			return "", errors.New("no more answers")
		}
		a := answers[0]
		answers = answers[1:]
		return a, nil
	}
	t.Cleanup(func() { readPassword = old })
	return &prompts
}

func TestCollectWithPasswordPrompt(t *testing.T) {
	for _, tc := range []struct {
		name, creds string
		args        []string
	}{
		{"credentials: password", "password", nil},
		{"--ask-pass", "", []string{"--ask-pass"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inv, srv := passwordInventory(t, tc.creds)
			prompts := stubPassword(t, "s3cret")
			out, err := run(t, append([]string{"collect", "-i", inv, "-o", "json", "-m", "linux"}, tc.args...)...)
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			// Both targets share user and address: one prompt, one connection.
			want := []string{"ops@" + srv.Addr() + "'s password: "}
			if !reflect.DeepEqual(*prompts, want) {
				t.Errorf("prompts = %q, want %q", *prompts, want)
			}
			if strings.Count(out, `"hostname": "web-1"`) != 2 {
				t.Errorf("want facts for both targets:\n%s", out)
			}
			if srv.Accepts() != 1 {
				t.Errorf("connections = %d, want 1", srv.Accepts())
			}
		})
	}
}

func TestCollectWrongPassword(t *testing.T) {
	inv, _ := passwordInventory(t, "password")
	stubPassword(t, "nope")
	out, err := run(t, "collect", "-i", inv, "-o", "json", "-m", "linux")
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 2 || !strings.Contains(out, "password rejected") {
		t.Errorf("err=%v\n%s", err, out)
	}
}

func TestCollectPasswordNoTerminal(t *testing.T) {
	inv, srv := passwordInventory(t, "password")
	old := readPassword
	readPassword = func(io.Writer, string) (string, error) { return "", errors.New("stdin is not a terminal") }
	t.Cleanup(func() { readPassword = old })
	_, err := run(t, "collect", "-i", inv, "-o", "json")
	if err == nil || !strings.Contains(err.Error(), "not a terminal") {
		t.Errorf("err = %v", err)
	}
	if srv.Accepts() != 0 {
		t.Errorf("connected %d times without a password", srv.Accepts())
	}
}

func TestKeyringSet(t *testing.T) {
	stored := map[string]string{}
	oldSet, oldDel := keyringSet, keyringDelete
	keyringSet = func(name, pw string) error { stored[name] = pw; return nil }
	keyringDelete = func(name string) error { delete(stored, name); return nil }
	t.Cleanup(func() { keyringSet, keyringDelete = oldSet, oldDel })

	stubPassword(t, "pw1", "pw1")
	if out, err := run(t, "keyring", "set", "lab"); err != nil || !strings.Contains(out, "stored keyring:lab") {
		t.Fatalf("set: %v %s", err, out)
	}
	if stored["lab"] != "pw1" {
		t.Errorf("stored = %v", stored)
	}

	stubPassword(t, "a", "b")
	if _, err := run(t, "keyring", "set", "lab2"); err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Errorf("mismatch: err = %v", err)
	}

	if _, err := runStdin(t, "pw2\n", "keyring", "set", "--stdin", "lab"); err != nil {
		t.Fatal(err)
	}
	if stored["lab"] != "pw2" {
		t.Errorf("stored = %v", stored)
	}
	if _, err := run(t, "keyring", "delete", "lab"); err != nil || len(stored) != 0 {
		t.Errorf("delete: %v, %v", err, stored)
	}
}

func TestFlattenFacts(t *testing.T) {
	got := flattenFacts("", map[string]any{
		"cpus": 4,
		"network": map[string]any{
			"interfaces": []map[string]any{{"name": "eth0", "mtu": 1500, "addresses": []string{"10.0.0.1/24", "fe80::1/64"}}},
			"bonds":      []map[string]any{},
		},
		"filesystems": []map[string]any{{"mountpoint": "/", "used_pct": 5.0}},
		"unavailable": map[string]string{"selinux": "missing"},
	})
	want := [][2]string{
		{"cpus", "4"},
		{"filesystems[/].mountpoint", "/"},
		{"filesystems[/].used_pct", "5"},
		{"network.bonds", "-"},
		{"network.interfaces[eth0].addresses", "10.0.0.1/24, fe80::1/64"},
		{"network.interfaces[eth0].mtu", "1500"},
		{"network.interfaces[eth0].name", "eth0"},
		{"unavailable.selinux", "missing"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q", got)
	}
}

func TestAskBecomePass(t *testing.T) {
	inv, srv := passwordInventory(t, "")
	prompts := stubPassword(t, "s3cret", "root-pw")
	out, err := run(t, "collect", "-i", inv, "-o", "json", "-m", "linux", "-k", "-K")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	// Login first, then sudo; one each for the shared user and host.
	want := []string{"ops@" + srv.Addr() + "'s password: ", "[sudo] password for ops@" + srv.Addr() + ": "}
	if !reflect.DeepEqual(*prompts, want) {
		t.Errorf("prompts = %q, want %q", *prompts, want)
	}
	if strings.Contains(out, "root-pw") || strings.Contains(out, "s3cret") {
		t.Error("a password appears in the output")
	}
}

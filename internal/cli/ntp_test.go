package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jeubanks/navigator/modules/linux"
	"github.com/jeubanks/navigator/pkg/transport/sshtest"
)

// ntpHost serves a Linux host running chrony, whose clock is offset from
// the test's clock by skew. It returns the inventory entry and the
// known_hosts line.
func ntpHost(t *testing.T, dir, name string, skew time.Duration, tracking string) (string, string) {
	t.Helper()
	key := sshtest.NewKey(t)
	now := time.Now().Add(skew)
	srv := sshtest.NewServer(t, sshtest.Commands(map[string]string{
		linux.CmdHostname:       name + "\n",
		linux.CmdUname:          "Linux 6.8.0 x86_64\n",
		linux.CmdNproc:          "4\n",
		linux.CmdLoadavg:        "0.10 0.20 0.30 1/100 1234\n",
		linux.CmdMeminfo:        "MemTotal: 1000 kB\nMemAvailable: 800 kB\n",
		linux.CmdUptime:         "100.0 50.0\n",
		linux.CmdTimeUnits:      "active\ninactive\ninactive\ninactive\ninactive\ninactive\n",
		linux.CmdChronyTracking: tracking,
		linux.CmdChronySources:  "^,*,192.0.2.1,2,9,377,5,0.000000304,0.000000437,0.052945994\n",
		linux.CmdChronyConf:     "server 192.0.2.1 iburst\n",
		linux.CmdClock:          fmt.Sprintf("%d.%09d\n", now.Unix(), now.Nanosecond()),
	}), key.Signer.PublicKey())
	entry := fmt.Sprintf(`  - name: %s
    kind: host
    platform: linux
    address: %s
    port: %d
    credentials: "file:%s"
`, name, srv.Host, srv.Port, filepath.ToSlash(key.WriteFile(t, dir, name)))
	return entry, srv.KnownHostsLine()
}

func TestNTPCommand(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	dir := t.TempDir()
	good := "C0000201,192.0.2.1,3,1795916147.6,0.000001081,0.0,0.0,14.4,0.0,0.03,0.05,0.02,521.9,Normal\n"
	unsynced := "00000000,,0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,1.0,1.0,0.0,Not synchronised\n"
	var targets, known strings.Builder
	for _, h := range []struct {
		name     string
		skew     time.Duration
		tracking string
	}{{"web-1", 0, good}, {"web-2", 0, good}, {"web-3", 90 * time.Second, unsynced}} {
		e, k := ntpHost(t, dir, h.name, h.skew, h.tracking)
		targets.WriteString(e)
		known.WriteString(k + "\n")
	}
	kh := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(kh, []byte(known.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	inv := filepath.Join(dir, "inv.yaml")
	body := fmt.Sprintf("defaults:\n  transport: ssh\n  user: ops\n  ssh:\n    known_hosts: [%q]\n    connect_timeout: 2s\ntargets:\n%s", kh, targets.String())
	if err := os.WriteFile(inv, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := run(t, "ntp", "-i", inv)
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 2 {
		t.Fatalf("want exit 2, got %v\n%s", err, out)
	}
	for _, want := range []string{"web-1", "chrony synchronized to 192.0.2.1, stratum 3", "linux.ntp: chrony is not synchronized", "ntp.skew: clock 90s ahead of the median of 2 NTP-synchronized targets"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}

	// nav check carries the fleet checks too, as module ntp.
	out, _ = run(t, "check", "-i", inv, "-o", "json")
	for _, want := range []string{`"id": "ntp.skew"`, `"id": "ntp.source-mismatch"`, `"target": "ntp:default"`} {
		if !strings.Contains(out, want) {
			t.Errorf("check json lacks %s", want)
		}
	}
	out, _ = run(t, "check", "-i", inv, "--no-ntp-fleet", "-o", "json")
	if strings.Contains(out, `"ntp.skew"`) {
		t.Error("--no-ntp-fleet kept the fleet checks")
	}
}

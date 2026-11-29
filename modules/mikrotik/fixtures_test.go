package mikrotik

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/transport"
	"github.com/jeubanks/navigator/pkg/transport/sshtest"
)

// allPaths is every menu the module reads.
var allPaths = slices.Concat(requiredPaths, optionalPaths, routePaths)

// loadFixture reads a testdata device directory into records per menu. A
// menu without a file is missing on that device.
func loadFixture(t testing.TB, dir string) map[string][]record {
	t.Helper()
	out := map[string][]record{}
	for _, p := range allPaths {
		b, err := os.ReadFile(filepath.Join(dir, fixtureName(p)))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		rs, err := decodeRecords(b)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		out[p] = rs
	}
	return out
}

// monitorFixture holds "/interface ethernet monitor <running ports> once".
const monitorFixture = "interface-ethernet-monitor.json"

// loadMonitor reads the monitor fixture into records by port name.
func loadMonitor(t testing.TB, dir string) map[string]record {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, monitorFixture))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	rs, err := decodeRecords(b)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]record{}
	for _, r := range rs {
		out[r["name"]] = r
	}
	return out
}

// cliHandler answers the module's :serialize commands from a testdata
// directory, and anything else like RouterOS answers an unknown command.
func cliHandler(t testing.TB, dir string) (sshtest.Handler, *[]string) {
	t.Helper()
	byCmd := map[string]string{}
	for _, p := range allPaths {
		byCmd[jsonCommand(p)] = filepath.Join(dir, fixtureName(p))
	}
	var seen []string
	return func(_ context.Context, cmd string, stdout, _ io.Writer) int {
		seen = append(seen, cmd)
		file, ok := byCmd[cmd]
		if strings.HasPrefix(cmd, ":put [:serialize to=json [/interface ethernet monitor ") {
			file, ok = filepath.Join(dir, monitorFixture), true
		}
		if !ok {
			t.Errorf("unexpected command %q", cmd)
			_, _ = io.WriteString(stdout, "bad command name x (line 1 column 1)\n")
			return 0
		}
		b, err := os.ReadFile(file)
		if err != nil {
			_, _ = io.WriteString(stdout, "bad command name poe (line 1 column 22)\n")
			return 0
		}
		_, _ = stdout.Write(b)
		return 0
	}, &seen
}

// sshEnv serves the switch1 recording over an in-process SSH server and
// returns an Env for a switch target that uses it.
func sshEnv(t *testing.T) (*module.Env, *[]string) {
	t.Helper()
	dir := crs328
	tmp := t.TempDir()
	key := sshtest.NewKey(t)
	h, seen := cliHandler(t, dir)
	srv := sshtest.NewServer(t, h, key.Signer.PublicKey())
	pool := transport.NewSSH(transport.SSHOptions{
		KnownHosts:    []string{srv.WriteKnownHosts(t, tmp)},
		AgentSocket:   filepath.Join(tmp, "no-agent"),
		IdentityFiles: []string{},
	})
	t.Cleanup(func() { _ = pool.Close() })
	tg := inventory.Target{
		Name: "switch1", Kind: inventory.KindSwitch, Platform: "routeros", Transport: "ssh",
		Address: srv.Host, Port: srv.Port, User: "admin",
		Credentials: "file:" + key.WriteFile(t, tmp, "id"),
	}
	return module.NewEnv(tg, transport.NewDialer(pool), nil), seen
}

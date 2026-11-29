package container

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestReadCLIContainerGoneMidRead(t *testing.T) {
	v, i, c, n, im := CLICommands("docker")
	out := map[string]string{
		v: `{"Client":{"Version":"29.1.0"},"Server":{"Version":"29.1.0"}}`, i: `{}`,
		c: podmanInspect, n: `[]`, im: `[]`,
	}
	fail := map[string]*ExitError{}
	run := func(_ context.Context, cmd string) (string, error) {
		if e := fail[cmd]; e != nil {
			return "", e
		}
		return out[cmd], nil
	}
	read := func() (*Snapshot, map[string]string, error) {
		return ReadCLI(context.Background(), run, "docker", Runtime{ID: Docker}, "cli", Options{Redact: true})
	}
	// Containers were removed between "ps" and "inspect": inspect still
	// prints the rest and exits non-zero.
	fail[c] = &ExitError{Code: 1, Stdout: podmanInspect, Stderr: "Error: No such object: 1234abcd\nError response from daemon: No such container: 5678\n"}
	fail[im] = &ExitError{Code: 125, Stdout: "[]\n", Stderr: "Error: inspecting object: sha256:feed: image not known\n"}
	s, partial, err := read()
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Containers) != 1 || s.Containers[0].Name != "web" || len(partial) != 0 {
		t.Errorf("containers = %+v, partial = %v", s.Containers, partial)
	}

	// A real failure, even with JSON on stdout, is still an error.
	fail[c] = &ExitError{Code: 1, Stdout: podmanInspect, Stderr: "Error: No such object: 1234\npermission denied while trying to connect\n"}
	if _, _, err := read(); err == nil || !strings.Contains(err.Error(), "exit 1: Error: No such object") {
		t.Errorf("mixed errors: %v", err)
	}
	fail[c] = &ExitError{Code: 1, Stdout: "[{", Stderr: "Error: No such object: 1234\n"}
	if _, _, err := read(); err == nil {
		t.Error("broken JSON accepted")
	}
	fail[c] = &ExitError{Code: 1, Stderr: "Cannot connect to the Docker daemon at unix:///run/docker.sock\n"}
	_, _, err = read()
	var ee *ExitError
	if !errors.As(err, &ee) || !DaemonDown(err.Error()) {
		t.Errorf("daemon down: %v", err)
	}
}

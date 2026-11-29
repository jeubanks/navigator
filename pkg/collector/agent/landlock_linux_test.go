package agent

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestLockdown runs in a child process, because Landlock cannot be undone.
func TestLockdown(t *testing.T) {
	if os.Getenv("NAV_LANDLOCK_CHILD") != "" {
		lockdownChild()
		return
	}
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestLockdown$")
	cmd.Env = append(os.Environ(), "NAV_LANDLOCK_CHILD="+dir)
	out, err := cmd.CombinedOutput()
	s := string(out)
	// AllThreadsSyscall needs a build without cgo, as the collector is;
	// go test -race uses cgo.
	if strings.Contains(s, "landlock unavailable") || strings.Contains(s, "operation not supported") {
		t.Skip(s)
	}
	if err != nil {
		t.Fatalf("child: %v\n%s", err, s)
	}
	for _, want := range []string{"write denied", "read allowed", "remove denied"} {
		if !strings.Contains(s, want) {
			t.Errorf("child said %q, want %q", s, want)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "new")); err == nil {
		t.Error("the locked-down child created a file")
	}
}

func lockdownChild() {
	dir := os.Getenv("NAV_LANDLOCK_CHILD")
	_ = os.WriteFile(filepath.Join(dir, "old"), []byte("x"), 0o600)
	sb, err := Lockdown()
	if err != nil {
		say(err.Error() + "\n")
		os.Exit(0)
	}
	what := sb.String()
	say(what + "\n")
	if err := os.WriteFile(filepath.Join(dir, "new"), []byte("x"), 0o600); errors.Is(err, syscall.EACCES) {
		say("write denied\n")
	}
	if _, err := os.ReadFile(filepath.Join(dir, "old")); err == nil {
		say("read allowed\n")
	}
	if err := os.Remove(filepath.Join(dir, "old")); errors.Is(err, syscall.EACCES) {
		say("remove denied\n")
	}
	if strings.Contains(what, "no TCP") {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			say("tcp denied\n")
		} else {
			_ = ln.Close()
		}
	}
	os.Exit(0)
}

func say(s string) { _, _ = os.Stdout.WriteString(s) }

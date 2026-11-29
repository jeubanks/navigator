package agent

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/pkg/collector/protocol"
)

// TestPrepareBeforeLockdown: once Landlock is on, another process's
// /proc/<pid>/ns/* and root cannot be opened, even by root; what Prepare
// opened before still works. Runs in a child, as Landlock is for good.
func TestPrepareBeforeLockdown(t *testing.T) {
	if os.Getenv("NAV_PREPARE_CHILD") != "" {
		prepareChild()
		return
	}
	other := exec.Command("sleep", "30")
	if err := other.Start(); err != nil {
		t.Skip("no sleep:", err)
	}
	defer func() { _ = other.Process.Kill(); _ = other.Wait() }()
	cmd := exec.Command(os.Args[0], "-test.run=^TestPrepareBeforeLockdown$")
	cmd.Env = append(os.Environ(), "NAV_PREPARE_CHILD="+strconv.Itoa(other.Process.Pid))
	out, err := cmd.CombinedOutput()
	s := string(out)
	if strings.Contains(s, "landlock unavailable") || strings.Contains(s, "operation not supported") {
		t.Skip(s)
	}
	if err != nil {
		t.Fatalf("child: %v\n%s", err, s)
	}
	for _, want := range []string{"prepared net open", "prepared root open", "mount ns scanned", "late open denied"} {
		if !strings.Contains(s, want) {
			t.Errorf("child said %q, want %q", s, want)
		}
	}
}

func prepareChild() {
	pid, _ := strconv.Atoi(os.Getenv("NAV_PREPARE_CHILD"))
	req := protocol.Request{Tasks: []protocol.Task{{Kind: protocol.KindNetns, PIDs: []int{pid}}, {Kind: protocol.KindMounts}}}
	pre := Prepare("", req)
	if _, err := Lockdown(); err != nil {
		say(err.Error() + "\n")
		os.Exit(0)
	}
	if h := pre.handle(pid); h != nil && h.net >= 0 && h.inode != 0 {
		say("prepared net open\n")
	}
	if h := pre.handle(pid); h != nil && h.root >= 0 && readResolvAt(h.root, "etc/resolv.conf") != nil {
		say("prepared root open\n")
	}
	if _, ok := pre.mnt.byPID[pid]; ok {
		say("mount ns scanned\n")
	}
	if h := openNS("", pid); h.net < 0 {
		say("late open denied\n")
	}
	os.Exit(0)
}

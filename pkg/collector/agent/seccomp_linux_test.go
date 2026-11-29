package agent

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jeubanks/navigator/pkg/collector/protocol"
)

// TestRestrict runs the whole sandbox in a child (it cannot be undone)
// and checks that what the collector must never do is refused while what
// it does still works.
func TestRestrict(t *testing.T) {
	if os.Getenv("NAV_RESTRICT_CHILD") != "" {
		restrictChild()
		return
	}
	other := exec.Command("sleep", "30")
	if err := other.Start(); err != nil {
		t.Skip("no sleep:", err)
	}
	defer func() { _ = other.Process.Kill(); _ = other.Wait() }()
	cmd := exec.Command(os.Args[0], "-test.run=^TestRestrict$")
	cmd.Env = append(os.Environ(), "NAV_RESTRICT_CHILD="+strconv.Itoa(other.Process.Pid))
	out, err := cmd.CombinedOutput()
	s := string(out)
	if strings.Contains(s, "operation not supported") {
		t.Skip(s) // AllThreadsSyscall needs a build without cgo
	}
	if err != nil {
		t.Fatalf("child: %v\n%s", err, s)
	}
	want := []string{"seccomp on", "udp denied", "tcp denied", "unix denied", "socketpair denied", "netlink ok",
		"exec denied", "kill other denied", "kill self ok", "ptrace denied", "unshare denied", "mount denied",
		"setns other type denied", "threads ok", "capset denied"}
	if os.Geteuid() == 0 {
		want = append(want, "net_admin dropped", "sys_admin kept", "prepared netns read")
	}
	for _, w := range want {
		if !strings.Contains(s, w) {
			t.Errorf("child said %q, want %q", s, w)
		}
	}
}

func restrictChild() {
	pid, _ := strconv.Atoi(os.Getenv("NAV_RESTRICT_CHILD"))
	pre := Prepare("", protocol.Request{Tasks: []protocol.Task{{Kind: protocol.KindNetns, PIDs: []int{pid}}}})
	_, _ = Lockdown()
	capErr, secErr := Restrict()
	if secErr != nil {
		say("restrict: " + secErr.Error() + "\n")
		os.Exit(0)
	}
	say("seccomp on\n")
	if capErr != nil {
		say("caps: " + capErr.Error() + "\n")
	}
	denied := func(what string, err error) {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			say(what + " denied\n")
		} else {
			say(what + " NOT denied: " + errString(err) + "\n")
		}
	}
	_, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	denied("udp", err)
	_, err = syscall.Socket(syscall.AF_INET6, syscall.SOCK_STREAM, 0)
	denied("tcp", err)
	_, err = syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	denied("unix", err)
	_, err = syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	denied("socketpair", err)
	if links, err := dumpLinks(); err == nil && len(links) > 0 {
		say("netlink ok\n")
	}
	denied("exec", syscall.Exec("/bin/true", []string{"true"}, nil))
	denied("kill other", syscall.Kill(pid, 0))
	if syscall.Kill(os.Getpid(), 0) == nil {
		say("kill self ok\n")
	}
	denied("ptrace", syscall.PtraceAttach(pid))
	denied("unshare", syscall.Unshare(syscall.CLONE_NEWNET))
	denied("mount", syscall.Mount("none", "/mnt", "tmpfs", 0, ""))
	if h := pre.handle(pid); h != nil && h.net >= 0 {
		_, _, e := syscall.RawSyscall(sysSetns, uintptr(h.net), 0, 0)
		denied("setns other type", e)
	}
	var none [2]unix.CapUserData
	denied("capset", unix.Capset(&unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}, &none[0]))
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runtime.LockOSThread() // a fresh thread each: clone must still work
			time.Sleep(5 * time.Millisecond)
		}()
	}
	wg.Wait()
	say("threads ok\n")
	if os.Geteuid() == 0 {
		hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
		var d [2]unix.CapUserData
		if unix.Capget(&hdr, &d[0]) == nil {
			if d[0].Effective&(1<<unix.CAP_NET_ADMIN) == 0 {
				say("net_admin dropped\n")
			}
			if d[0].Effective&(1<<unix.CAP_SYS_ADMIN) != 0 {
				say("sys_admin kept\n")
			}
		}
		if ns := netnsOf("", pid, pre.handle(pid)); ns.Error == "" && len(ns.Interfaces) > 0 {
			say("prepared netns read\n")
		} else {
			say("netns: " + ns.Error + "\n")
		}
	}
	os.Exit(0)
}

func errString(err error) string {
	if err == nil {
		return "no error"
	}
	return err.Error()
}

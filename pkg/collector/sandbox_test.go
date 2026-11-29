package collector

import "testing"

func TestSandboxVerdict(t *testing.T) {
	for s, want := range map[string]bool{
		"": true, "none: landlock unavailable: function not implemented": true,
		"landlock ABI 3: no file writes; TCP not restricted (kernel before 6.7)":                                                                                        false,
		"landlock ABI 6: no file writes, no TCP, no abstract sockets":                                                                                                   false,
		"landlock ABI 6: no file writes, no TCP, no abstract sockets; seccomp: netlink sockets only, no exec, mount, ptrace or signals to others; capabilities dropped": false,
		"no landlock (landlock unavailable: function not implemented); seccomp: netlink sockets only":                                                                   true,
		"landlock ABI 6: no file writes, no TCP; no seccomp (seccomp: invalid argument)":                                                                                true,
	} {
		if warn, _ := SandboxVerdict(s); warn != want {
			t.Errorf("SandboxVerdict(%q) warn = %v, want %v", s, warn, want)
		}
	}
}

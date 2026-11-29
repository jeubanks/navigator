package agent

import (
	"fmt"
	"strconv"

	"github.com/jeubanks/navigator/pkg/collector/protocol"
)

// Sandbox is what the kernel enforces on the collector: Landlock for
// files and TCP, seccomp and a smaller capability set for the rest.
type Sandbox struct {
	ABI      int
	Files    bool // no file creation, writes, renames or removal
	Truncate bool // truncate(2) too (ABI 3)
	TCP      bool // no TCP bind or connect (ABI 4, Linux 6.7)
	Scoped   bool // no abstract unix sockets outside (ABI 6)
	Seccomp  bool // the seccomp filter is on (see Restrict)
	Caps     bool // capabilities dropped to what the tasks need

	LandlockErr, SeccompErr, CapsErr string // why one is missing
}

// String is the response's sandbox text. It names every gap, so whoever
// reads it knows what is not enforced.
func (s Sandbox) String() string {
	var out string
	if s.Files {
		out = "landlock ABI " + strconv.Itoa(s.ABI) + ": no file writes"
		if !s.Truncate {
			out += " (truncate allowed)"
		}
		if s.TCP {
			out += ", no TCP"
		} else {
			out += "; TCP not restricted (kernel before 6.7)"
		}
		if s.Scoped {
			out += ", no abstract sockets"
		}
	} else {
		out = "no landlock"
		if s.LandlockErr != "" {
			out += " (" + s.LandlockErr + ")"
		}
	}
	if s.Seccomp {
		out += "; seccomp: netlink sockets only, no exec, mount, ptrace or signals to others"
	} else {
		out += "; no seccomp"
		if s.SeccompErr != "" {
			out += " (" + s.SeccompErr + ")"
		}
	}
	if s.Caps {
		out += "; capabilities dropped"
	} else if s.CapsErr != "" {
		out += "; capabilities kept (" + s.CapsErr + ")"
	}
	return out
}

// CheckSandbox says whether sb (or the error from Lockdown) meets the
// request's policy: SandboxWarn (or empty) always does; SandboxFiles needs
// Landlock's file rules; SandboxFull needs file and TCP rules and the
// seccomp filter.
func CheckSandbox(policy string, sb Sandbox, lockErr error) error {
	switch policy {
	case "", protocol.SandboxWarn:
		return nil
	case protocol.SandboxFiles, protocol.SandboxFull:
	default:
		return fmt.Errorf("unknown sandbox policy %q", policy)
	}
	if lockErr != nil {
		return fmt.Errorf("collector_sandbox: %s needs Landlock, which this kernel does not give: %w", policy, lockErr)
	}
	if !sb.Files {
		return fmt.Errorf("collector_sandbox: %s needs Landlock file rules", policy)
	}
	if policy == protocol.SandboxFull && !sb.TCP {
		return fmt.Errorf("collector_sandbox: full needs Landlock TCP rules (ABI 4, Linux 6.7); this kernel has ABI %d", sb.ABI)
	}
	if policy == protocol.SandboxFull && !sb.Seccomp {
		return fmt.Errorf("collector_sandbox: full needs the seccomp filter: %s", sb.SeccompErr)
	}
	return nil
}

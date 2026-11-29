package agent

import (
	"errors"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/pkg/collector/protocol"
)

func TestCheckSandbox(t *testing.T) {
	none := errors.New("landlock unavailable")
	rhel9 := Sandbox{ABI: 3, Files: true, Truncate: true}
	full := Sandbox{ABI: 6, Files: true, Truncate: true, TCP: true, Scoped: true}
	cases := []struct {
		policy string
		sb     Sandbox
		err    error
		ok     bool
	}{
		{"", Sandbox{}, none, true},
		{protocol.SandboxWarn, Sandbox{}, none, true},
		{protocol.SandboxFiles, Sandbox{}, none, false},
		{protocol.SandboxFiles, rhel9, nil, true},
		{protocol.SandboxFull, rhel9, nil, false},
		{protocol.SandboxFull, full, nil, true},
		{"strict", full, nil, false},
	}
	for _, c := range cases {
		if err := CheckSandbox(c.policy, c.sb, c.err); (err == nil) != c.ok {
			t.Errorf("CheckSandbox(%q, %+v, %v) = %v, want ok %v", c.policy, c.sb, c.err, err, c.ok)
		}
	}
	if s := rhel9.String(); !strings.Contains(s, "TCP not restricted") {
		t.Errorf("String() hides the TCP gap: %q", s)
	}
	if s := full.String(); !strings.Contains(s, "no TCP") || strings.Contains(s, "not restricted") {
		t.Errorf("String() = %q", s)
	}
}

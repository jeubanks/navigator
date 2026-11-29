package agent

import (
	"encoding/binary"
	"os"
	"testing"
)

func nla(typ uint16, payload []byte) []byte {
	b := make([]byte, 4, 4+len(payload)+3)
	binary.NativeEndian.PutUint16(b[0:2], uint16(4+len(payload)))
	binary.NativeEndian.PutUint16(b[2:4], typ)
	b = append(b, payload...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func TestLinkKind(t *testing.T) {
	info := append(nla(1, []byte("veth\x00")), nla(2|1<<15, []byte{1, 2, 3, 4})...)
	if got := linkKind(info); got != "veth" {
		t.Errorf("kind = %q", got)
	}
	if got := linkKind(nla(2, []byte("x"))); got != "" {
		t.Errorf("no kind = %q", got)
	}
	if got := linkKind([]byte{0xff, 0xff, 1}); got != "" {
		t.Errorf("garbage = %q", got)
	}
}

// TestOwnNamespace dumps the test's own namespace: it must at least have
// loopback.
func TestOwnNamespace(t *testing.T) {
	ns := netnsOf("", 0, nil)
	if ns.Error != "" {
		t.Skip("netlink unavailable here:", ns.Error)
	}
	found := false
	for _, i := range ns.Interfaces {
		if i.Name == "lo" && i.MTU > 0 {
			found = true
		}
	}
	if !found {
		t.Errorf("no lo in %+v", ns.Interfaces)
	}
	if os.Geteuid() != 0 {
		if other := netnsOf("", 1, nil); other.Error == "" {
			t.Log("entered PID 1's namespace without root (user namespaces?)")
		}
	}
}

package mikrotik

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/transport"
)

// fixtureName is the testdata file for a menu: /interface/bridge/host is
// interface-bridge-host.json.
func fixtureName(path string) string {
	return strings.ReplaceAll(strings.Trim(path, "/"), "/", "-") + ".json"
}

// TestRecordFixtures records the JSON each menu returns over SSH into a
// testdata directory, with MACs, serials and IPv6 addresses replaced, since
// the repository is public. It only runs print/get commands. It is skipped
// unless NAV_RECORD_TARGET (user@host) and NAV_RECORD_DIR are set, and uses
// the SSH agent, the default keys or NAV_RECORD_CREDENTIALS, and
// known_hosts:
//
//	NAV_RECORD_TARGET=john@10.0.10.2 NAV_RECORD_DIR=testdata/crs328 go test -run TestRecordFixtures ./modules/mikrotik
func TestRecordFixtures(t *testing.T) {
	target, dir := os.Getenv("NAV_RECORD_TARGET"), os.Getenv("NAV_RECORD_DIR")
	if target == "" || dir == "" {
		t.Skip("set NAV_RECORD_TARGET and NAV_RECORD_DIR to record fixtures")
	}
	user, host, _ := strings.Cut(target, "@")
	pool := transport.NewSSH(transport.SSHOptions{})
	defer func() { _ = pool.Close() }()
	ctx := context.Background()
	tr, err := pool.Dial(ctx, inventory.Target{Name: host, Transport: "ssh", Address: host, User: user, Credentials: os.Getenv("NAV_RECORD_CREDENTIALS")})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	sc := newScrubber()
	for _, p := range slices.Concat(requiredPaths, optionalPaths, routePaths) {
		res, err := tr.Run(ctx, jsonCommand(p))
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		out := filepath.Join(dir, fixtureName(p))
		_ = os.Remove(out)
		if cliError(res.Stdout) != nil {
			t.Logf("%s: %s (left out)", p, firstLine(res.Stdout))
			continue
		}
		if err := os.WriteFile(out, []byte(sc.scrub(res.Stdout)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Port rate and duplex of the running ethernet ports. The SFP EEPROM
	// dump and module serial are dropped.
	b, err := os.ReadFile(filepath.Join(dir, fixtureName(pInterface)))
	if err != nil {
		t.Fatal(err)
	}
	ifs, err := decodeRecords(b)
	if err != nil {
		t.Fatal(err)
	}
	var ports []string
	for _, r := range ifs {
		if r["type"] == "ether" && r.bool("running") {
			ports = append(ports, r["name"])
		}
	}
	res, err := tr.Run(ctx, ethMonitorCommand(ports))
	if err != nil || cliError(res.Stdout) != nil {
		t.Fatalf("ethernet monitor: %v %s", err, firstLine(res.Stdout))
	}
	out := eepromRe.ReplaceAllString(sc.scrub(res.Stdout), "")
	out = vendorSerialRe.ReplaceAllString(out, `"sfp-vendor-serial":"SCRUBBED"`)
	if err := os.WriteFile(filepath.Join(dir, monitorFixture), []byte(out), 0o644); err != nil {
		t.Fatal(err)
	}
}

var (
	macRe    = regexp.MustCompile(`(?i)\b[0-9a-f]{2}(:[0-9a-f]{2}){5}\b`)
	serialRe = regexp.MustCompile(`"(serial-number|software-id)":"[^"]*"`)
	// The SFP EEPROM dump (with the module serial) and the vendor serial.
	eepromRe       = regexp.MustCompile(`"eeprom":"(?:[^"\\]|\\.)*",`)
	vendorSerialRe = regexp.MustCompile(`"sfp-vendor-serial":"[^"]*"`)
	// IPv6 addresses with at least three groups, so times like 12:34:56 stay.
	ipv6Re = regexp.MustCompile(`(?i)\b[0-9a-f]{1,4}(:[0-9a-f]{0,4}){2,7}(/\d+)?`)
)

// scrubber replaces identifying values consistently, so a MAC that appears
// in several tables still matches after scrubbing.
type scrubber struct {
	macs, v6 map[string]string
}

func newScrubber() *scrubber { return &scrubber{macs: map[string]string{}, v6: map[string]string{}} }

func (s *scrubber) scrub(in string) string {
	out := macRe.ReplaceAllStringFunc(in, func(m string) string {
		k := strings.ToLower(m)
		if _, ok := s.macs[k]; !ok {
			n := len(s.macs) + 1
			// Keep the multicast bit so unicast checks behave the same.
			prefix := "02"
			if isMulticastMAC(k) {
				prefix = "03"
			}
			s.macs[k] = fmt.Sprintf("%s:00:5e:%02x:%02x:%02x", prefix, n>>16&0xff, n>>8&0xff, n&0xff)
		}
		return s.macs[k]
	})
	out = serialRe.ReplaceAllString(out, `"$1":"SCRUBBED0001"`)
	return ipv6Re.ReplaceAllStringFunc(out, func(a string) string {
		if !strings.Contains(a, "::") && strings.Count(a, ":") < 7 {
			return a
		}
		k := strings.ToLower(a)
		if _, ok := s.v6[k]; !ok {
			n := len(s.v6) + 1
			if strings.HasPrefix(k, "fe80") {
				s.v6[k] = fmt.Sprintf("fe80::%x", n)
			} else {
				s.v6[k] = fmt.Sprintf("2001:db8::%x", n)
			}
			if i := strings.IndexByte(a, '/'); i >= 0 {
				s.v6[k] += a[i:]
			}
		}
		return s.v6[k]
	})
}

func isMulticastMAC(m string) bool { return strings.IndexByte("13579bdf", m[1]) >= 0 }

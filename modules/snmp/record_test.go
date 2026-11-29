package snmp

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/transport"
	snmpc "github.com/jeubanks/navigator/pkg/transport/snmp"
)

// TestRecordFixtures polls a live agent the way the module does (GET and
// WALK only) and writes every answer to <NAV_RECORD_DIR>/walk.txt, with
// MACs, serials and IPv6 addresses replaced, since the repository is
// public. It is skipped unless NAV_RECORD_SNMP_TARGET (the address) and
// NAV_RECORD_DIR are set. NAV_RECORD_SNMP_CREDENTIALS is the community
// reference (default keyring:<address>); NAV_RECORD_SNMP_VERSION picks 1,
// 2c or 3:
//
//	NAV_SNMP_COMMUNITY=<community> NAV_RECORD_SNMP_TARGET=10.0.10.2 \
//	NAV_RECORD_SNMP_CREDENTIALS=env:NAV_SNMP_COMMUNITY \
//	NAV_RECORD_DIR=testdata/crs328 go test -run TestRecordFixtures ./modules/snmp
func TestRecordFixtures(t *testing.T) {
	addr, dir := os.Getenv("NAV_RECORD_SNMP_TARGET"), os.Getenv("NAV_RECORD_DIR")
	if addr == "" || dir == "" {
		t.Skip("set NAV_RECORD_SNMP_TARGET and NAV_RECORD_DIR to record fixtures")
	}
	creds := os.Getenv("NAV_RECORD_SNMP_CREDENTIALS")
	if creds == "" {
		creds = "keyring:" + addr
	}
	tg := inventory.Target{Name: addr, Address: addr, Transport: "snmp", Credentials: creds, Vars: map[string]any{}}
	if v := os.Getenv("NAV_RECORD_SNMP_VERSION"); v != "" {
		tg.Vars[snmpc.VarVersion] = v
	}
	cfg, err := snmpc.ConfigFrom(tg, (&transport.Secrets{}).Resolve)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	c, err := snmpc.Dial(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	rec := &recorder{Client: c}
	s, err := read(ctx, rec, "snmp", readLimits{maxRows: defaultMaxRows, maxRoutes: defaultMaxRoutes})
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range s.unavailable {
		t.Logf("unavailable: %s: %s", k, v)
	}
	sc := newScrubber()
	lines := make([]string, 0, len(rec.pdus))
	for _, p := range rec.pdus {
		lines = append(lines, snmpc.FormatPDU(sc.pdu(p)))
	}
	slices.SortFunc(lines, func(a, b string) int {
		oa, _, _ := strings.Cut(a, " ")
		ob, _, _ := strings.Cut(b, " ")
		return snmpc.CompareOIDs(oa, ob)
	})
	lines = slices.Compact(lines)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	head := fmt.Sprintf("# Recorded with TestRecordFixtures; MACs, serials and IPv6 addresses are scrubbed.\n# %d variables.\n", len(lines))
	if err := os.WriteFile(filepath.Join(dir, "walk.txt"), []byte(head+strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %d variables", len(lines))
}

// recorder keeps every answer a client returns, including the exceptions
// a GET returns for missing scalars.
type recorder struct {
	snmpc.Client
	pdus []snmpc.PDU
}

func (r *recorder) Get(ctx context.Context, oids ...string) ([]snmpc.PDU, error) {
	ps, err := r.Client.Get(ctx, oids...)
	for _, p := range ps {
		if !p.Missing() {
			r.pdus = append(r.pdus, p)
		}
	}
	return ps, err
}

func (r *recorder) Walk(ctx context.Context, root string, fn func(snmpc.PDU) error) error {
	return r.Client.Walk(ctx, root, func(p snmpc.PDU) error {
		r.pdus = append(r.pdus, p)
		return fn(p)
	})
}

var (
	macTextRe = regexp.MustCompile(`(?i)\b[0-9a-f]{2}([:-][0-9a-f]{2}){5}\b`)
	// IPv6 addresses with at least three groups, so times like 12:34:56
	// stay.
	ipv6Re = regexp.MustCompile(`(?i)\b[0-9a-f]{1,4}(:[0-9a-f]{0,4}){2,7}(/\d+)?`)
)

// Columns whose six-octet values are always MACs.
var macColumns = []string{
	cIfPhysAddress, cIPNetToPhysPhys, cIPNetToMediaPhys, oBridgeAddress, cLagPortActorSystemID, cLagPortPartnerSystemID,
}

// LLDP ID columns hold a MAC or a name ("ether1" is six octets too), so
// only binary six-octet values there are MACs.
var lldpIDColumns = []string{oLldpLocChassisID, cLldpRemChassisID, cLldpRemPortID, cLldpLocPortID}

// Columns indexed by a MAC in the last six arcs.
var macIndexed = []string{cQFdbPort, cQFdbStatus, cTpFdbPort, cTpFdbStatus}

// Columns that hold serial numbers.
var serialColumns = []string{cEntSerial, oMtxrSerial}

// scrubber replaces identifying values consistently, so a MAC that appears
// in several tables, as octets or as text, still matches after scrubbing.
type scrubber struct {
	macs, v6 map[string]string
}

func newScrubber() *scrubber { return &scrubber{macs: map[string]string{}, v6: map[string]string{}} }

func under(oid string, cols []string) bool {
	for _, c := range cols {
		if snmpc.Under(oid, c) {
			return true
		}
	}
	return false
}

func (s *scrubber) pdu(p snmpc.PDU) snmpc.PDU {
	p.Bytes = slices.Clone(p.Bytes)
	if under(p.OID, macIndexed) {
		p.OID = s.indexMAC(p.OID)
	}
	if under(p.OID, []string{cIPNetToPhysPhys, cIPNetToPhysType, cIPNetToPhysState, cIPAddressIfIndex, cIPAddressType, cIPAddressPrefix, cIPAddressOrigin}) {
		p.OID = s.indexV6(p.OID)
	}
	if p.Type == snmpc.OctetString && under(p.OID, serialColumns) && len(p.Bytes) > 0 {
		p.Bytes = []byte("SCRUBBED0001")
		return p
	}
	if p.Type == snmpc.OctetString && len(p.Bytes) == 6 && (under(p.OID, macColumns) || (under(p.OID, lldpIDColumns) && !printableASCII(p.Bytes))) {
		p.Bytes = s.macBytes(p.Bytes)
		return p
	}
	if p.Type == snmpc.OctetString && printableASCII(p.Bytes) {
		p.Bytes = []byte(s.text(string(p.Bytes)))
	}
	if p.Type == snmpc.OID {
		p.Text = s.indexV6(p.Text)
	}
	return p
}

func (s *scrubber) mac(norm string) string {
	if _, ok := s.macs[norm]; !ok {
		n := len(s.macs) + 1
		// Keep the multicast bit so unicast checks behave the same.
		prefix := "02"
		if strings.IndexByte("13579bdf", norm[1]) >= 0 {
			prefix = "03"
		}
		s.macs[norm] = fmt.Sprintf("%s:00:5e:%02x:%02x:%02x", prefix, n>>16&0xff, n>>8&0xff, n&0xff)
	}
	return s.macs[norm]
}

func (s *scrubber) macBytes(b []byte) []byte {
	m := s.mac(fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5]))
	out := make([]byte, 6)
	for i := range 6 {
		v, _ := strconv.ParseUint(m[i*3:i*3+2], 16, 8)
		out[i] = byte(v)
	}
	return out
}

func (s *scrubber) text(in string) string {
	out := macTextRe.ReplaceAllStringFunc(in, func(m string) string {
		r := s.mac(strings.ToLower(strings.ReplaceAll(m, "-", ":")))
		if m == strings.ToUpper(m) {
			r = strings.ToUpper(r)
		}
		return r
	})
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

// indexMAC scrubs a MAC held in the last six arcs of an OID.
func (s *scrubber) indexMAC(oid string) string {
	parts := strings.Split(oid, ".")
	if len(parts) < 7 {
		return oid
	}
	b := make([]byte, 6)
	for i, p := range parts[len(parts)-6:] {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return oid
		}
		b[i] = byte(n)
	}
	for i, v := range s.macBytes(b) {
		parts[len(parts)-6+i] = strconv.Itoa(int(v))
	}
	return strings.Join(parts, ".")
}

// indexV6 scrubs IPv6 addresses written into an OID as type 2, length 16
// and sixteen arcs.
func (s *scrubber) indexV6(oid string) string {
	parts := strings.Split(oid, ".")
	for i := 0; i+18 <= len(parts); i++ {
		if parts[i] != "2" || parts[i+1] != "16" {
			continue
		}
		b := make([]byte, 16)
		ok := true
		for j := range 16 {
			n, err := strconv.Atoi(parts[i+2+j])
			if err != nil || n < 0 || n > 255 {
				ok = false
				break
			}
			b[j] = byte(n)
		}
		if !ok {
			continue
		}
		a := fmt.Sprintf("%x", b)
		if strings.HasPrefix(a, "fe80") || strings.HasPrefix(a, "ff") || strings.HasPrefix(a, "00000000") {
			continue // link-local, multicast and loopback say nothing about the site
		}
		k := "idx:" + a
		if _, seen := s.v6[k]; !seen {
			s.v6[k] = fmt.Sprintf("%d", len(s.v6)+1)
		}
		n, _ := strconv.Atoi(s.v6[k])
		// 2001:db8::<n>
		repl := []int{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, n >> 8 & 0xff, n & 0xff}
		for j, v := range repl {
			parts[i+2+j] = strconv.Itoa(v)
		}
		i += 17
	}
	return strings.Join(parts, ".")
}

func printableASCII(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

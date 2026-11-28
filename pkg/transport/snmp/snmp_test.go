package snmp

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/jeubanks/navigator/pkg/inventory"
)

const sampleWalk = `# comment
.1.3.6.1.2.1.1.5.0 octets "sw1"
.1.3.6.1.2.1.1.2.0 oid .1.3.6.1.4.1.9.1.1
.1.3.6.1.2.1.1.3.0 timeticks 12345
.1.3.6.1.2.1.2.2.1.6.1 octets "\x00\x1b,\x00\x00\x01"
.1.3.6.1.2.1.2.2.1.6.10 octets ""
.1.3.6.1.2.1.2.2.1.6.2 octets "\xff\x00\x00\x00\x00\x02"
.1.3.6.1.2.1.2.2.1.8.1 integer 1
.1.3.6.1.2.1.4.20.1.3.10.0.0.1 ipaddress 255.255.255.0
.1.3.6.1.2.1.31.1.1.1.6.1 counter64 18446744073709551615
.1.3.6.1.2.1.31.1.1.1.15.1 gauge32 1000
.1.3.6.1.2.1.2.2.1.14.1 counter32 7
`

func TestWalkFileRoundTrip(t *testing.T) {
	ps, err := ParseWalk(strings.NewReader(sampleWalk))
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 11 {
		t.Fatalf("%d PDUs", len(ps))
	}
	for _, p := range ps {
		line := FormatPDU(p)
		q, err := parseLine(line)
		if err != nil || FormatPDU(q) != line {
			t.Errorf("round trip %q: %q %v", line, FormatPDU(q), err)
		}
	}
	if ps[3].Bytes[2] != ',' || len(ps[3].Bytes) != 6 || ps[8].Uint != 1<<64-1 || ps[8].Number() != 1<<63-1 {
		t.Errorf("values: %v %d", ps[3].Bytes, ps[8].Uint)
	}
	for _, bad := range []string{"1.3.6 integer 1", ".1.3 integer x", ".1.3 bogus 1", `.1.3 octets "unterminated`} {
		if _, err := ParseWalk(strings.NewReader(bad)); err == nil {
			t.Errorf("ParseWalk(%q) succeeded", bad)
		}
	}
}

func TestCompareOIDs(t *testing.T) {
	in := []string{".1.3.6.1.2.1.2.2.1.6.10", ".1.3.6.1.2.1.2.2.1.6.2", ".1.3.6.1.2.1.2.2.1.6", ".1.3.6.1.2.1.10", ".1.3.6.1.2.1.2"}
	slices.SortFunc(in, CompareOIDs)
	want := []string{".1.3.6.1.2.1.2", ".1.3.6.1.2.1.2.2.1.6", ".1.3.6.1.2.1.2.2.1.6.2", ".1.3.6.1.2.1.2.2.1.6.10", ".1.3.6.1.2.1.10"}
	if !slices.Equal(in, want) {
		t.Errorf("sorted = %v", in)
	}
	if !Under(".1.3.6.1.2.1.2.2.1.6.1", ".1.3.6.1.2.1.2.2.1.6") || Under(".1.3.6.1.2.1.2.2.1.60", ".1.3.6.1.2.1.2.2.1.6") {
		t.Error("Under")
	}
}

func TestStatic(t *testing.T) {
	ps, _ := ParseWalk(strings.NewReader(sampleWalk))
	s := NewStatic(ps)
	var got []string
	if err := s.Walk(context.Background(), ".1.3.6.1.2.1.2.2.1.6", func(p PDU) error { got = append(got, p.OID); return nil }); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{".1.3.6.1.2.1.2.2.1.6.1", ".1.3.6.1.2.1.2.2.1.6.2", ".1.3.6.1.2.1.2.2.1.6.10"}) {
		t.Errorf("walk = %v", got)
	}
	g, _ := s.Get(context.Background(), ".1.3.6.1.2.1.1.5.0", ".1.3.6.1.2.1.1.6.0")
	if g[0].String() != "sw1" || !g[1].Missing() {
		t.Errorf("get = %+v", g)
	}
	stop := errors.New("stop")
	if err := s.Walk(context.Background(), ".1.3", func(PDU) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("walk error = %v", err)
	}
}

func resolver(secrets map[string]string) (Resolver, *[]string) {
	var asked []string
	return func(ref, label string) (string, error) {
		asked = append(asked, ref+" "+label)
		v, ok := secrets[ref]
		if !ok {
			return "", errors.New("no secret " + ref)
		}
		return v, nil
	}, &asked
}

func TestConfigFromV2c(t *testing.T) {
	r, asked := resolver(map[string]string{"keyring:sw1-snmp": "s3cret-community"})
	tg := inventory.Target{Name: "sw1", Address: "192.0.2.1", Transport: "snmp", Credentials: "keyring:sw1-snmp",
		Vars: map[string]any{VarTimeout: "2s", VarRetries: 1, VarMaxRepetitions: 500}}
	c, err := ConfigFrom(tg, r)
	if err != nil {
		t.Fatal(err)
	}
	if c.Version != V2c || c.Community != "s3cret-community" || c.Timeout != 2*time.Second || c.Retries != 1 || c.MaxRepetitions != 100 {
		t.Errorf("config = %+v", c)
	}
	if len(*asked) != 1 || (*asked)[0] != "keyring:sw1-snmp SNMP community for sw1" {
		t.Errorf("asked = %v", *asked)
	}
	if s := c.String(); strings.Contains(s, "s3cret") || s != "snmp v2c 192.0.2.1:161" {
		t.Errorf("String() = %q", s)
	}
	tg.Credentials = ""
	if _, err := ConfigFrom(tg, r); err == nil || !strings.Contains(err.Error(), "community") {
		t.Errorf("no community: %v", err)
	}
	tg.Credentials, tg.Vars = "keyring:sw1-snmp", map[string]any{VarVersion: "4"}
	if _, err := ConfigFrom(tg, r); err == nil {
		t.Error("version 4 accepted")
	}
}

func TestConfigFromV3(t *testing.T) {
	r, asked := resolver(map[string]string{"keyring:a": "auth-pass-123", "env:PRIV": "priv-pass-456"})
	base := inventory.Target{Name: "sw1", Address: "192.0.2.1", User: "nav", Credentials: "keyring:a"}
	cases := []struct {
		name string
		vars map[string]any
		want Config
		err  string
	}{
		{"auth default sha", map[string]any{VarVersion: 3}, Config{Level: AuthNoPriv, AuthProtocol: "sha", AuthPassword: "auth-pass-123"}, ""},
		{"authpriv from priv creds", map[string]any{VarVersion: "v3", VarAuthProtocol: "SHA256", VarPrivCredentials: "env:PRIV"},
			Config{Level: AuthPriv, AuthProtocol: "sha256", AuthPassword: "auth-pass-123", PrivProtocol: "aes", PrivPassword: "priv-pass-456"}, ""},
		{"priv without creds", map[string]any{VarVersion: "3", VarPrivProtocol: "aes256"}, Config{}, "snmp_priv_credentials"},
		{"bad level", map[string]any{VarVersion: "3", VarSecurityLevel: "max"}, Config{}, "security_level"},
		{"bad auth", map[string]any{VarVersion: "3", VarAuthProtocol: "crc32"}, Config{}, "auth protocol"},
		{"user from vars", map[string]any{VarVersion: "3", VarUser: "ro-user"}, Config{User: "ro-user", Level: AuthNoPriv, AuthProtocol: "sha", AuthPassword: "auth-pass-123"}, ""},
	}
	for _, c := range cases {
		tg := base
		tg.Vars = c.vars
		got, err := ConfigFrom(tg, r)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: err = %v, want %q", c.name, err, c.err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		want := c.want
		want.Address, want.Version = "192.0.2.1", V3
		if want.User == "" {
			want.User = "nav"
		}
		if got != want {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, want)
		}
		if s := got.String(); strings.Contains(s, "pass") {
			t.Errorf("%s: String() leaks a secret: %q", c.name, s)
		}
	}
	// noAuthNoPriv needs no secret at all.
	*asked = nil
	tg := base
	tg.Credentials, tg.Vars = "", map[string]any{VarVersion: "3"}
	got, err := ConfigFrom(tg, r)
	if err != nil || got.Level != NoAuthNoPriv || len(*asked) != 0 {
		t.Errorf("noAuthNoPriv: %+v %v asked %v", got, err, *asked)
	}
	// Short passwords fail before any packet.
	r2, _ := resolver(map[string]string{"keyring:a": "short"})
	tg.Credentials, tg.Vars = "keyring:a", map[string]any{VarVersion: "3"}
	if _, err := ConfigFrom(tg, r2); err == nil || !strings.Contains(err.Error(), "8 characters") {
		t.Errorf("short password: %v", err)
	}
}

func TestGosnmpSettings(t *testing.T) {
	c := Config{Address: "192.0.2.1", Version: V3, User: "nav", Level: AuthPriv, AuthProtocol: "sha512", AuthPassword: "a-password", PrivProtocol: "aes256c", PrivPassword: "p-password", Context: "vlan-10"}
	g := c.gosnmp()
	usm := g.SecurityParameters.(*gosnmp.UsmSecurityParameters)
	if g.Version != gosnmp.Version3 || g.MsgFlags != gosnmp.AuthPriv || g.ContextName != "vlan-10" || g.Port != 161 || g.Transport != "udp" ||
		usm.UserName != "nav" || usm.AuthenticationProtocol != gosnmp.SHA512 || usm.PrivacyProtocol != gosnmp.AES256C ||
		usm.AuthenticationPassphrase != "a-password" || usm.PrivacyPassphrase != "p-password" || g.Timeout != 5*time.Second || g.Retries != 2 || g.MaxRepetitions != 20 {
		t.Errorf("gosnmp = %+v usm %+v", g, usm)
	}
	c.Level = AuthNoPriv
	if u := c.gosnmp().SecurityParameters.(*gosnmp.UsmSecurityParameters); u.PrivacyPassphrase != "" || u.PrivacyProtocol != 0 {
		t.Errorf("authNoPriv sends a privacy key: %+v", u)
	}
}

func TestSecretsFor(t *testing.T) {
	tg := inventory.Target{Name: "sw1", Address: "192.0.2.1", User: "nav", Credentials: "password",
		Vars: map[string]any{VarVersion: "3", VarPrivCredentials: "keyring:p"}}
	s, err := Secrets(tg)
	if err != nil || len(s) != 2 || s[0].Ref != "password" || s[1].Ref != "keyring:p" ||
		s[0].Label != "SNMPv3 auth password for nav@sw1" || s[1].Label != "SNMPv3 privacy password for nav@sw1" {
		t.Errorf("Secrets = %+v %v", s, err)
	}
}

// agent is a minimal SNMP v2c agent over UDP that answers GET and
// GETBULK from recorded PDUs, and drops anything with another community
// or of another type (it never answers a SET).
type agent struct {
	addr      *net.UDPAddr
	community string
	pdus      []PDU
	mu        sync.Mutex
	types     []gosnmp.PDUType
}

func newAgent(t *testing.T, community string, pdus []PDU) *agent {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	a := &agent{addr: conn.LocalAddr().(*net.UDPAddr), community: community, pdus: NewStatic(pdus).pdus}
	go a.serve(conn)
	return a
}

func (a *agent) serve(conn *net.UDPConn) {
	buf := make([]byte, 65535)
	dec := &gosnmp.GoSNMP{Version: gosnmp.Version2c, Logger: gosnmp.NewLogger(nil)}
	for {
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		req, err := dec.SnmpDecodePacket(buf[:n])
		if err != nil || req.Community != a.community {
			continue
		}
		a.mu.Lock()
		a.types = append(a.types, req.PDUType)
		a.mu.Unlock()
		resp := &gosnmp.SnmpPacket{Version: gosnmp.Version2c, Community: a.community, PDUType: gosnmp.GetResponse, RequestID: req.RequestID, Logger: gosnmp.NewLogger(nil)}
		switch req.PDUType {
		case gosnmp.GetRequest:
			for _, v := range req.Variables {
				resp.Variables = append(resp.Variables, a.exact(v.Name))
			}
		case gosnmp.GetBulkRequest:
			for _, v := range req.Variables {
				resp.Variables = append(resp.Variables, a.next(v.Name, int(req.MaxRepetitions))...)
			}
		default:
			continue
		}
		b, err := resp.MarshalMsg()
		if err != nil {
			continue
		}
		_, _ = conn.WriteToUDP(b, from)
	}
}

func (a *agent) exact(oid string) gosnmp.SnmpPDU {
	for _, p := range a.pdus {
		if p.OID == oid {
			return wire(p)
		}
	}
	return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.NoSuchObject}
}

func (a *agent) next(oid string, n int) []gosnmp.SnmpPDU {
	var out []gosnmp.SnmpPDU
	for _, p := range a.pdus {
		if CompareOIDs(p.OID, oid) > 0 && len(out) < n {
			out = append(out, wire(p))
		}
	}
	if len(out) == 0 {
		out = append(out, gosnmp.SnmpPDU{Name: oid, Type: gosnmp.EndOfMibView})
	}
	return out
}

func wire(p PDU) gosnmp.SnmpPDU {
	w := gosnmp.SnmpPDU{Name: p.OID}
	switch p.Type {
	case Integer:
		w.Type, w.Value = gosnmp.Integer, int(p.Int)
	case OctetString:
		w.Type, w.Value = gosnmp.OctetString, p.Bytes
	case OID:
		w.Type, w.Value = gosnmp.ObjectIdentifier, p.Text
	case IPAddress:
		w.Type, w.Value = gosnmp.IPAddress, p.Text
	case Counter32:
		w.Type, w.Value = gosnmp.Counter32, uint32(p.Uint) //nolint:gosec // test data
	case Gauge32:
		w.Type, w.Value = gosnmp.Gauge32, uint32(p.Uint) //nolint:gosec // test data
	case TimeTicks:
		w.Type, w.Value = gosnmp.TimeTicks, uint32(p.Uint) //nolint:gosec // test data
	case Counter64:
		w.Type, w.Value = gosnmp.Counter64, p.Uint
	}
	return w
}

func TestDialV2cOverUDP(t *testing.T) {
	ps, _ := ParseWalk(strings.NewReader(sampleWalk))
	a := newAgent(t, "test-community", ps)
	ctx := context.Background()
	c, err := Dial(ctx, Config{Address: "127.0.0.1", Port: a.addr.Port, Version: V2c, Community: "test-community", MaxRepetitions: 2, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	g, err := c.Get(ctx, ".1.3.6.1.2.1.1.5.0", ".1.3.6.1.2.1.1.3.0", ".1.3.6.1.2.1.1.6.0")
	if err != nil {
		t.Fatal(err)
	}
	if g[0].String() != "sw1" || g[1].Type != TimeTicks || g[1].Uint != 12345 || !g[2].Missing() {
		t.Errorf("get = %+v", g)
	}
	var got []PDU
	if err := c.Walk(ctx, ".1.3.6.1.2.1.2.2.1.6", func(p PDU) error { got = append(got, p); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || mac6(got[0].Bytes) != "001b2c000001" || got[2].OID != ".1.3.6.1.2.1.2.2.1.6.10" {
		t.Errorf("walk = %+v", got)
	}
	var hc []PDU
	_ = c.Walk(ctx, ".1.3.6.1.2.1.31.1.1.1.6", func(p PDU) error { hc = append(hc, p); return nil })
	if len(hc) != 1 || hc[0].Type != Counter64 || hc[0].Uint != 1<<64-1 {
		t.Errorf("counter64 = %+v", hc)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, typ := range a.types {
		if typ != gosnmp.GetRequest && typ != gosnmp.GetBulkRequest {
			t.Errorf("agent saw PDU type %v", typ)
		}
	}
}

func TestDialWrongCommunityTimesOut(t *testing.T) {
	a := newAgent(t, "right", nil)
	c, err := Dial(context.Background(), Config{Address: "127.0.0.1", Port: a.addr.Port, Version: V2c, Community: "bad-secret", Timeout: 100 * time.Millisecond, Retries: -1})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_, err = c.Get(context.Background(), ".1.3.6.1.2.1.1.5.0")
	if err == nil || !strings.Contains(err.Error(), "no response") || strings.Contains(err.Error(), "bad-secret") {
		t.Errorf("err = %v", err)
	}
}

func mac6(b []byte) string {
	const hex = "0123456789abcdef"
	var s strings.Builder
	for _, c := range b {
		s.WriteByte(hex[c>>4])
		s.WriteByte(hex[c&15])
	}
	return s.String()
}

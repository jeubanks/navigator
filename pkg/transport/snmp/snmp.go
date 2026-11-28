// Package snmp is Navigator's read-only SNMP client. It wraps
// github.com/gosnmp/gosnmp (BSD-2-Clause) behind a small interface that
// only offers GET and WALK, so no module can send a SET by mistake.
//
// v1, v2c and v3 (USM: MD5, SHA-1 and SHA-2 auth; DES and AES privacy) are
// supported. Communities and v3 passwords are credential references
// (keyring:<name>, env:<VAR> or password), never values in the inventory.
package snmp

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gosnmp/gosnmp"
)

// Type is the SNMP type of a value.
type Type string

// Value types. The last four are exceptions an agent returns instead of a
// value.
const (
	Integer        Type = "integer"
	OctetString    Type = "octets"
	OID            Type = "oid"
	IPAddress      Type = "ipaddress"
	Counter32      Type = "counter32"
	Gauge32        Type = "gauge32"
	TimeTicks      Type = "timeticks"
	Counter64      Type = "counter64"
	Opaque         Type = "opaque"
	Null           Type = "null"
	NoSuchObject   Type = "nosuchobject"
	NoSuchInstance Type = "nosuchinstance"
	EndOfMibView   Type = "endofmibview"
)

// PDU is one variable binding: an OID and its value.
type PDU struct {
	OID  string // dotted, with a leading dot: .1.3.6.1.2.1.1.5.0
	Type Type
	// Int holds Integer values; Uint holds counters, gauges and timeticks;
	// Bytes holds octet strings and opaque values; Text holds OIDs and IP
	// addresses.
	Int   int64
	Uint  uint64
	Bytes []byte
	Text  string
}

// Missing reports whether the agent had no value (an exception or null).
func (p PDU) Missing() bool {
	switch p.Type {
	case Null, NoSuchObject, NoSuchInstance, EndOfMibView, "":
		return true
	}
	return false
}

// Number returns any numeric value as int64 (counters above MaxInt64 are
// clamped), and 0 for other types.
func (p PDU) Number() int64 {
	switch p.Type {
	case Integer:
		return p.Int
	case Counter32, Gauge32, TimeTicks, Counter64:
		if p.Uint > 1<<63-1 {
			return 1<<63 - 1
		}
		return int64(p.Uint)
	}
	return 0
}

// String returns the value as text: octet strings as they are, numbers in
// decimal, OIDs and addresses as dotted strings.
func (p PDU) String() string {
	switch p.Type {
	case OctetString, Opaque:
		return string(p.Bytes)
	case OID, IPAddress:
		return p.Text
	case Integer:
		return strconv.FormatInt(p.Int, 10)
	case Counter32, Gauge32, TimeTicks, Counter64:
		return strconv.FormatUint(p.Uint, 10)
	}
	return ""
}

// Client reads an SNMP agent. Walk calls fn for every variable under
// root, in order; an error from fn stops the walk and is returned.
// A missing subtree is not an error: fn is just never called.
type Client interface {
	Get(ctx context.Context, oids ...string) ([]PDU, error)
	Walk(ctx context.Context, root string, fn func(PDU) error) error
	Close() error
}

// Version is an SNMP protocol version.
type Version string

// Versions.
const (
	V1  Version = "1"
	V2c Version = "2c"
	V3  Version = "3"
)

// SecurityLevel is a v3 security level.
type SecurityLevel string

// v3 security levels.
const (
	NoAuthNoPriv SecurityLevel = "noAuthNoPriv"
	AuthNoPriv   SecurityLevel = "authNoPriv"
	AuthPriv     SecurityLevel = "authPriv"
)

// Config says how to reach one agent. It holds secrets, so it is never
// logged or written out; see Config.String.
type Config struct {
	Address string
	Port    int // default 161
	Network string
	Version Version

	// Community is the v1/v2c community.
	Community string

	// v3 USM settings.
	User         string
	Level        SecurityLevel
	AuthProtocol string // md5, sha, sha224, sha256, sha384, sha512
	AuthPassword string
	PrivProtocol string // des, aes, aes192, aes256, aes192c, aes256c
	PrivPassword string
	Context      string // v3 context name

	Timeout        time.Duration // per request; default 5s
	Retries        int           // default 2
	MaxRepetitions uint32        // GETBULK size; default 20
}

// String describes c without its secrets.
func (c Config) String() string {
	s := fmt.Sprintf("snmp v%s %s", c.Version, net.JoinHostPort(c.Address, strconv.Itoa(c.port())))
	if c.Version == V3 {
		s += fmt.Sprintf(" user %s %s", c.User, c.Level)
		if c.AuthProtocol != "" && c.Level != NoAuthNoPriv {
			s += " " + strings.ToUpper(c.AuthProtocol)
		}
		if c.PrivProtocol != "" && c.Level == AuthPriv {
			s += "/" + strings.ToUpper(c.PrivProtocol)
		}
	}
	return s
}

func (c Config) port() int {
	if c.Port == 0 {
		return 161
	}
	return c.Port
}

var authProtocols = map[string]gosnmp.SnmpV3AuthProtocol{
	"md5": gosnmp.MD5, "sha": gosnmp.SHA, "sha1": gosnmp.SHA, "sha224": gosnmp.SHA224,
	"sha256": gosnmp.SHA256, "sha384": gosnmp.SHA384, "sha512": gosnmp.SHA512,
}

var privProtocols = map[string]gosnmp.SnmpV3PrivProtocol{
	"des": gosnmp.DES, "aes": gosnmp.AES, "aes128": gosnmp.AES, "aes192": gosnmp.AES192,
	"aes256": gosnmp.AES256, "aes192c": gosnmp.AES192C, "aes256c": gosnmp.AES256C,
}

// Validate checks c before any packet is sent.
func (c Config) Validate() error {
	if c.Address == "" {
		return errors.New("snmp: no address")
	}
	switch c.Version {
	case V1, V2c:
		if c.Community == "" {
			return errors.New("snmp: no community")
		}
	case V3:
		if c.User == "" {
			return errors.New("snmp v3: no user (set the target's user or vars.snmp_user)")
		}
		switch c.Level {
		case NoAuthNoPriv:
		case AuthNoPriv, AuthPriv:
			if _, ok := authProtocols[strings.ToLower(c.AuthProtocol)]; !ok {
				return fmt.Errorf("snmp v3: auth protocol %q: want md5, sha, sha224, sha256, sha384 or sha512", c.AuthProtocol)
			}
			if len(c.AuthPassword) < 8 {
				return errors.New("snmp v3: the auth password must be at least 8 characters")
			}
			if c.Level == AuthPriv {
				if _, ok := privProtocols[strings.ToLower(c.PrivProtocol)]; !ok {
					return fmt.Errorf("snmp v3: privacy protocol %q: want des, aes, aes192, aes256, aes192c or aes256c", c.PrivProtocol)
				}
				if len(c.PrivPassword) < 8 {
					return errors.New("snmp v3: the privacy password must be at least 8 characters")
				}
			}
		default:
			return fmt.Errorf("snmp v3: security level %q: want noAuthNoPriv, authNoPriv or authPriv", c.Level)
		}
	default:
		return fmt.Errorf("snmp: version %q: want 1, 2c or 3", c.Version)
	}
	switch c.Network {
	case "", "udp", "tcp":
	default:
		return fmt.Errorf("snmp: network %q: want udp or tcp", c.Network)
	}
	return nil
}

func (c Config) gosnmp() *gosnmp.GoSNMP {
	g := &gosnmp.GoSNMP{
		Target:         c.Address,
		Port:           uint16(c.port()), //nolint:gosec // ports are checked by the inventory
		Transport:      c.Network,
		Timeout:        c.Timeout,
		Retries:        c.Retries,
		MaxRepetitions: c.MaxRepetitions,
		MaxOids:        gosnmp.MaxOids,
	}
	if g.Transport == "" {
		g.Transport = "udp"
	}
	if g.Timeout <= 0 {
		g.Timeout = 5 * time.Second
	}
	if c.Retries == 0 {
		g.Retries = 2
	}
	if g.Retries < 0 {
		g.Retries = 0
	}
	if g.MaxRepetitions == 0 {
		g.MaxRepetitions = 20
	}
	switch c.Version {
	case V1:
		g.Version, g.Community = gosnmp.Version1, c.Community
	case V2c:
		g.Version, g.Community = gosnmp.Version2c, c.Community
	case V3:
		g.Version = gosnmp.Version3
		g.SecurityModel = gosnmp.UserSecurityModel
		g.ContextName = c.Context
		usm := &gosnmp.UsmSecurityParameters{UserName: c.User}
		switch c.Level {
		case NoAuthNoPriv:
			g.MsgFlags = gosnmp.NoAuthNoPriv
		case AuthNoPriv:
			g.MsgFlags = gosnmp.AuthNoPriv
		case AuthPriv:
			g.MsgFlags = gosnmp.AuthPriv
		}
		if c.Level != NoAuthNoPriv {
			usm.AuthenticationProtocol = authProtocols[strings.ToLower(c.AuthProtocol)]
			usm.AuthenticationPassphrase = c.AuthPassword
		}
		if c.Level == AuthPriv {
			usm.PrivacyProtocol = privProtocols[strings.ToLower(c.PrivProtocol)]
			usm.PrivacyPassphrase = c.PrivPassword
		}
		g.SecurityParameters = usm
	}
	return g
}

// Dial opens a client for c. Over UDP nothing is sent until the first
// request.
func Dial(ctx context.Context, c Config) (Client, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	g := c.gosnmp()
	g.Context = ctx
	if err := g.Connect(); err != nil {
		return nil, fmt.Errorf("snmp: connect %s: %w", net.JoinHostPort(c.Address, strconv.Itoa(c.port())), err)
	}
	return &client{g: g, desc: c.String()}, nil
}

// client is a Client over gosnmp. gosnmp is not safe for concurrent use,
// so requests are serialised, which also keeps load on the agent low.
type client struct {
	mu   sync.Mutex
	g    *gosnmp.GoSNMP
	desc string
}

func (c *client) Get(ctx context.Context, oids ...string) ([]PDU, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.g.Context = ctx
	var out []PDU
	for len(oids) > 0 {
		n := min(len(oids), c.g.MaxOids)
		pkt, err := c.g.Get(oids[:n])
		if err != nil {
			return nil, c.wrap(err)
		}
		if pkt.Error == gosnmp.NoSuchName && n > 1 {
			// v1 fails the whole request for one missing OID: ask one
			// at a time.
			for _, o := range oids[:n] {
				one, err := c.g.Get([]string{o})
				if err != nil {
					return nil, c.wrap(err)
				}
				if one.Error != gosnmp.NoError || len(one.Variables) == 0 {
					out = append(out, PDU{OID: o, Type: NoSuchObject})
					continue
				}
				out = append(out, convert(one.Variables[0]))
			}
			oids = oids[n:]
			continue
		}
		if pkt.Error == gosnmp.NoSuchName {
			out = append(out, PDU{OID: oids[0], Type: NoSuchObject})
			oids = oids[n:]
			continue
		}
		if pkt.Error != gosnmp.NoError {
			return nil, fmt.Errorf("snmp: %s: get: %s", c.desc, pkt.Error)
		}
		for _, v := range pkt.Variables {
			out = append(out, convert(v))
		}
		oids = oids[n:]
	}
	return out, nil
}

func (c *client) Walk(ctx context.Context, root string, fn func(PDU) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.g.Context = ctx
	walk := c.g.BulkWalk
	if c.g.Version == gosnmp.Version1 {
		walk = c.g.Walk
	}
	var fnErr error
	err := walk(root, func(v gosnmp.SnmpPDU) error {
		p := convert(v)
		if p.Missing() {
			return nil
		}
		if err := fn(p); err != nil {
			fnErr = err
			return err
		}
		return nil
	})
	if fnErr != nil {
		return fnErr
	}
	if err != nil {
		return c.wrap(err)
	}
	return nil
}

func (c *client) wrap(err error) error {
	if ctxErr := c.g.Context.Err(); ctxErr != nil {
		return ctxErr
	}
	msg := err.Error()
	if strings.Contains(msg, "timeout") || strings.Contains(msg, "Timeout") {
		return fmt.Errorf("snmp: %s: no response (wrong community or v3 credentials, an ACL, or SNMP is off): %w", c.desc, err)
	}
	return fmt.Errorf("snmp: %s: %w", c.desc, err)
}

func (c *client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.g.Conn == nil {
		return nil
	}
	return c.g.Conn.Close()
}

// convert turns a gosnmp binding into a PDU.
func convert(v gosnmp.SnmpPDU) PDU {
	p := PDU{OID: v.Name}
	if !strings.HasPrefix(p.OID, ".") {
		p.OID = "." + p.OID
	}
	switch v.Type {
	case gosnmp.Integer:
		p.Type, p.Int = Integer, gosnmp.ToBigInt(v.Value).Int64()
	case gosnmp.OctetString, gosnmp.BitString:
		p.Type = OctetString
		p.Bytes, _ = v.Value.([]byte)
	case gosnmp.Opaque:
		p.Type = Opaque
		switch x := v.Value.(type) {
		case []byte:
			p.Bytes = x
		default:
			p.Bytes = []byte(fmt.Sprint(x))
		}
	case gosnmp.ObjectIdentifier:
		p.Type = OID
		p.Text, _ = v.Value.(string)
	case gosnmp.IPAddress:
		p.Type = IPAddress
		p.Text, _ = v.Value.(string)
	case gosnmp.Counter32, gosnmp.Gauge32, gosnmp.TimeTicks, gosnmp.Counter64, gosnmp.Uinteger32:
		p.Uint = toUint(v.Value)
		switch v.Type {
		case gosnmp.Counter32:
			p.Type = Counter32
		case gosnmp.TimeTicks:
			p.Type = TimeTicks
		case gosnmp.Counter64:
			p.Type = Counter64
		default:
			p.Type = Gauge32
		}
	case gosnmp.NoSuchObject:
		p.Type = NoSuchObject
	case gosnmp.NoSuchInstance:
		p.Type = NoSuchInstance
	case gosnmp.EndOfMibView:
		p.Type = EndOfMibView
	default:
		p.Type = Null
	}
	return p
}

func toUint(v any) uint64 {
	b := gosnmp.ToBigInt(v)
	if b.Sign() < 0 {
		return 0
	}
	if !b.IsUint64() {
		return math.MaxUint64
	}
	return b.Uint64()
}

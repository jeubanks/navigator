// Package mndp decodes and listens for MikroTik Neighbor Discovery
// Protocol announcements (UDP 5678). RouterOS devices send them on every
// interface with discovery enabled, so a machine on the same layer 2
// segment hears every MikroTik there, even ones with no address in the
// swept range. Listening is passive; Request is the one packet nav sends,
// the same four-byte refresh Winbox sends, which asks devices to announce
// now instead of at their next interval.
//
// The decoder is written from the protocol's public description: a
// four-byte header (two reserved bytes and a sequence number) followed by
// type-length-value fields with 16-bit big-endian type and length.
package mndp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
	"unicode"
)

// Port is the MNDP UDP port.
const Port = 5678

// Field types.
const (
	tMAC       = 1
	tIdentity  = 5
	tVersion   = 7
	tPlatform  = 8
	tUptime    = 10
	tSoftware  = 11
	tBoard     = 12
	tUnpack    = 14
	tIPv6      = 15
	tInterface = 16
	tIPv4      = 17
)

// maxPacket caps what nav reads of one announcement.
const maxPacket = 1500

// Announcement is one decoded MNDP packet.
type Announcement struct {
	MAC       string        `json:"mac,omitempty" yaml:"mac,omitempty"`
	Identity  string        `json:"identity,omitempty" yaml:"identity,omitempty"`
	Version   string        `json:"version,omitempty" yaml:"version,omitempty"`
	Platform  string        `json:"platform,omitempty" yaml:"platform,omitempty"`
	Uptime    time.Duration `json:"uptime,omitempty" yaml:"uptime,omitempty"`
	Software  string        `json:"software_id,omitempty" yaml:"software_id,omitempty"`
	Board     string        `json:"board,omitempty" yaml:"board,omitempty"`
	Interface string        `json:"interface,omitempty" yaml:"interface,omitempty"`
	IPv4      string        `json:"ipv4,omitempty" yaml:"ipv4,omitempty"`
	IPv6      string        `json:"ipv6,omitempty" yaml:"ipv6,omitempty"`
	// From is the address the packet came from.
	From string `json:"from,omitempty" yaml:"from,omitempty"`
}

// Decode parses one MNDP packet. Unknown fields are skipped; a packet
// with no MAC and no identity is an error (a refresh request, or not MNDP).
func Decode(b []byte) (Announcement, error) {
	var a Announcement
	if len(b) < 4 {
		return a, errors.New("mndp: short packet")
	}
	b = b[4:]
	for len(b) >= 4 {
		typ := binary.BigEndian.Uint16(b[0:2])
		n := int(binary.BigEndian.Uint16(b[2:4]))
		if 4+n > len(b) {
			return a, fmt.Errorf("mndp: field %d overruns the packet", typ)
		}
		v := b[4 : 4+n]
		b = b[4+n:]
		switch typ {
		case tMAC:
			if n == 6 {
				a.MAC = net.HardwareAddr(v).String()
			}
		case tIdentity:
			a.Identity = text(v)
		case tVersion:
			a.Version = text(v)
		case tPlatform:
			a.Platform = text(v)
		case tUptime:
			if n == 4 {
				a.Uptime = time.Duration(binary.LittleEndian.Uint32(v)) * time.Second
			}
		case tSoftware:
			a.Software = text(v)
		case tBoard:
			a.Board = text(v)
		case tInterface:
			a.Interface = text(v)
		case tIPv4:
			if n == 4 {
				a.IPv4 = netip.AddrFrom4([4]byte(v)).String()
			}
		case tIPv6:
			if n == 16 {
				a.IPv6 = netip.AddrFrom16([16]byte(v)).String()
			}
		}
	}
	if a.MAC == "" && a.Identity == "" {
		return a, errors.New("mndp: no MAC or identity")
	}
	return a, nil
}

// Encode builds an announcement packet. nav never sends one to the
// network; it is for tests and fake senders.
func Encode(a Announcement) []byte {
	b := []byte{0, 0, 0, 1}
	add := func(t uint16, v []byte) {
		b = binary.BigEndian.AppendUint16(b, t)
		b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
		b = append(b, v...)
	}
	if m, err := net.ParseMAC(a.MAC); err == nil && len(m) == 6 {
		add(tMAC, m)
	}
	for _, f := range []struct {
		t uint16
		v string
	}{{tIdentity, a.Identity}, {tVersion, a.Version}, {tPlatform, a.Platform}, {tSoftware, a.Software}, {tBoard, a.Board}, {tInterface, a.Interface}} {
		if f.v != "" {
			add(f.t, []byte(f.v))
		}
	}
	if a.Uptime > 0 {
		add(tUptime, binary.LittleEndian.AppendUint32(nil, uint32(a.Uptime/time.Second)))
	}
	if ip, err := netip.ParseAddr(a.IPv4); err == nil && ip.Is4() {
		v := ip.As4()
		add(tIPv4, v[:])
	}
	if ip, err := netip.ParseAddr(a.IPv6); err == nil && ip.Is6() {
		v := ip.As16()
		add(tIPv6, v[:])
	}
	return b
}

// text decodes a string field. MNDP is unauthenticated broadcast, so a
// field can hold anything: control characters (line breaks, terminal
// escapes) become spaces before the text reaches tables, the TUI or a
// comment in navigator.yaml.
func text(v []byte) string {
	s := strings.ToValidUTF8(strings.TrimRight(string(v), "\x00"), "")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

// Request is the refresh packet that asks devices to announce now.
var Request = []byte{0, 0, 0, 0}

// Listener receives announcements on a bound UDP socket.
type Listener struct {
	conn net.PacketConn
}

// Listen binds addr (":5678" normally). It fails when the port is in use,
// for example by Winbox.
func Listen(addr string) (*Listener, error) {
	c, err := net.ListenPacket("udp4", addr)
	if err != nil {
		return nil, err
	}
	return &Listener{conn: c}, nil
}

// Addr is the bound address.
func (l *Listener) Addr() net.Addr { return l.conn.LocalAddr() }

// Refresh sends Request to each address (subnet broadcast addresses).
func (l *Listener) Refresh(to []netip.AddrPort) error {
	var errs []error
	for _, a := range to {
		if _, err := l.conn.WriteTo(Request, net.UDPAddrFromAddrPort(a)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Run reads announcements until ctx ends, calling fn for each one it can
// decode. It closes the socket when it returns.
func (l *Listener) Run(ctx context.Context, fn func(Announcement)) error {
	defer func() { _ = l.conn.Close() }()
	buf := make([]byte, maxPacket)
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}
		_ = l.conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, from, err := l.conn.ReadFrom(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		a, err := Decode(buf[:n])
		if err != nil {
			continue
		}
		if u, ok := from.(*net.UDPAddr); ok {
			a.From = u.AddrPort().Addr().Unmap().String()
		}
		fn(a)
	}
}

package mndp

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

// raw is an announcement written out by hand: header, then
// type-length-value fields.
var raw = []byte{
	0x00, 0x00, 0x00, 0x07, // header, sequence 7
	0x00, 0x01, 0x00, 0x06, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02, // MAC
	0x00, 0x05, 0x00, 0x07, 'S', 'w', 'i', 't', 'c', 'h', '1', // identity
	0x00, 0x07, 0x00, 0x0d, '7', '.', '2', '4', '.', '2', ' ', '(', 's', 't', 'a', 'b', 'l', // version
	0x00, 0x08, 0x00, 0x08, 'M', 'i', 'k', 'r', 'o', 'T', 'i', 'k', // platform
	0x00, 0x0a, 0x00, 0x04, 0x10, 0x0e, 0x00, 0x00, // uptime 3600s, little endian
	0x00, 0x0c, 0x00, 0x0e, 'C', 'R', 'S', '3', '2', '8', '-', '2', '4', 'P', '-', '4', 'S', '+', // board
	0x00, 0x0e, 0x00, 0x01, 0x01, // unpack
	0x00, 0x10, 0x00, 0x09, 'M', 'G', 'M', 'T', '_', 'V', 'L', 'A', 'N', // interface
	0x00, 0x11, 0x00, 0x04, 10, 0, 10, 2, // IPv4
	0x00, 0x63, 0x00, 0x02, 0xff, 0xff, // unknown type, skipped
}

func TestDecode(t *testing.T) {
	a, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	want := Announcement{MAC: "02:00:00:00:00:02", Identity: "Switch1", Version: "7.24.2 (stabl", Platform: "MikroTik",
		Uptime: time.Hour, Board: "CRS328-24P-4S+", Interface: "MGMT_VLAN", IPv4: "10.0.10.2"}
	if a != want {
		t.Errorf("Decode = %+v\nwant     %+v", a, want)
	}
	if _, err := Decode(Request); err == nil {
		t.Error("refresh request decoded as an announcement")
	}
	if _, err := Decode(raw[:12]); err == nil {
		t.Error("truncated field accepted")
	}
	b, err := Decode(Encode(want))
	if err != nil || b != want {
		t.Errorf("round trip = %+v, %v", b, err)
	}
}

func TestListen(t *testing.T) {
	l, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// A fake device answers the refresh with an announcement.
	dev, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dev.Close() }()
	go func() {
		buf := make([]byte, 16)
		n, from, err := dev.ReadFrom(buf)
		if err == nil && n == 4 {
			_, _ = dev.WriteTo([]byte("not mndp"), from)
			_, _ = dev.WriteTo(raw, from)
		}
	}()
	if err := l.Refresh([]netip.AddrPort{dev.LocalAddr().(*net.UDPAddr).AddrPort()}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got := make(chan Announcement, 2)
	go func() { _ = l.Run(ctx, func(a Announcement) { got <- a; cancel() }) }()
	select {
	case a := <-got:
		if a.Identity != "Switch1" || a.From != "127.0.0.1" {
			t.Errorf("heard %+v", a)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no announcement")
	}
}

// MNDP is unauthenticated: control characters in a field become spaces.
func TestDecodeControlChars(t *testing.T) {
	a, err := Decode(Encode(Announcement{Identity: "x\x1b[2J", Board: "hAP\n  - name: rogue\r ", IPv4: "10.0.10.9"}))
	if err != nil {
		t.Fatal(err)
	}
	if a.Board != "hAP   - name: rogue" || a.Identity != "x [2J" {
		t.Errorf("Decode kept control characters: %q %q", a.Board, a.Identity)
	}
}

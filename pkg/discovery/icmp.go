package discovery

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// Ping sends one ICMP echo request to each address over an unprivileged
// datagram ICMP socket and returns the round trip of those that answer.
// It needs no root: macOS allows these sockets to any user, Linux when
// net.ipv4.ping_group_range covers the user's group. Elsewhere (Windows)
// it returns an error and the sweep goes on with TCP and ARP.
func Ping(ctx context.Context, addrs []netip.Addr, lim *Limiter, timeout time.Duration) (map[netip.Addr]time.Duration, error) {
	if runtime.GOOS == "windows" {
		return nil, errors.New("unprivileged ICMP is not available on Windows")
	}
	c, err := icmp.ListenPacket("udp4", "0.0.0.0")
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	id := os.Getpid() & 0xffff
	sent := map[netip.Addr]time.Time{}
	got := map[netip.Addr]time.Duration{}
	var mu sync.Mutex
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			n, peer, err := c.ReadFrom(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					return
				}
				return
			}
			m, err := icmp.ParseMessage(1, buf[:n])
			if err != nil || m.Type != ipv4.ICMPTypeEchoReply {
				continue
			}
			var ip netip.Addr
			switch p := peer.(type) {
			case *net.UDPAddr:
				ip = p.AddrPort().Addr().Unmap()
			case *net.IPAddr:
				ip, _ = netip.AddrFromSlice(p.IP)
				ip = ip.Unmap()
			}
			mu.Lock()
			if t, ok := sent[ip]; ok {
				if _, dup := got[ip]; !dup {
					got[ip] = time.Since(t)
				}
			}
			mu.Unlock()
		}
	}()
	for i, a := range addrs {
		if lim.Wait(ctx) != nil {
			break
		}
		msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: id, Seq: i & 0xffff, Data: []byte("nav-discover")}}
		b, err := msg.Marshal(nil)
		if err != nil {
			continue
		}
		mu.Lock()
		sent[a] = time.Now()
		mu.Unlock()
		if _, err := c.WriteTo(b, &net.UDPAddr{IP: a.AsSlice()}); err != nil {
			if i == 0 {
				_ = c.Close()
				<-done
				return nil, err
			}
		}
	}
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	<-done
	mu.Lock()
	defer mu.Unlock()
	return got, ctx.Err()
}

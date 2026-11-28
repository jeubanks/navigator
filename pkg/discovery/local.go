package discovery

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// LocalNet is one IPv4 subnet this machine has an address on.
type LocalNet struct {
	Interface string       `json:"interface" yaml:"interface"`
	Addr      netip.Addr   `json:"addr" yaml:"addr"`
	Prefix    netip.Prefix `json:"prefix" yaml:"prefix"`
}

// LocalNetworks lists the IPv4 subnets of this machine's interfaces that
// are up, leaving out loopback, link-local, point-to-point links (VPN
// tunnels) and host routes (/31 and /32). It needs no privileges.
func LocalNetworks() ([]LocalNet, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []LocalNet
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			ones, _ := ipn.Mask.Size()
			if !ip.Is4() || ip.IsLinkLocalUnicast() || ip.IsLoopback() || ones > 30 {
				continue
			}
			out = append(out, LocalNet{Interface: i.Name, Addr: ip, Prefix: netip.PrefixFrom(ip, ones).Masked()})
		}
	}
	return out, nil
}

// LocalAddrs returns this machine's own addresses, so a sweep can mark
// itself.
func LocalAddrs() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(ipn.IP); ok {
				out[ip.Unmap()] = true
			}
		}
	}
	return out
}

// DefaultGateway returns the IPv4 default gateway of this machine, or an
// invalid address when it cannot tell. It reads /proc/net/route on Linux,
// "route -n get default" on macOS and the BSDs, and "route print" on
// Windows.
func DefaultGateway(ctx context.Context) netip.Addr {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	switch runtime.GOOS {
	case "linux", "android":
		f, err := os.Open("/proc/net/route")
		if err != nil {
			return netip.Addr{}
		}
		defer func() { _ = f.Close() }()
		return ParseProcNetRoute(f)
	case "windows":
		out, err := exec.CommandContext(ctx, "route", "print", "-4", "0.0.0.0").Output()
		if err != nil {
			return netip.Addr{}
		}
		return ParseWindowsRoute(string(out))
	default:
		out, err := exec.CommandContext(ctx, "route", "-n", "get", "default").Output()
		if err != nil {
			return netip.Addr{}
		}
		return ParseBSDRoute(string(out))
	}
}

// ParseProcNetRoute reads the default gateway from Linux /proc/net/route.
func ParseProcNetRoute(r io.Reader) netip.Addr {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		b, err := hex.DecodeString(f[2])
		if err != nil || len(b) != 4 {
			continue
		}
		var a [4]byte
		binary.LittleEndian.PutUint32(a[:], binary.BigEndian.Uint32(b))
		if ip := netip.AddrFrom4(a); !ip.IsUnspecified() {
			return ip
		}
	}
	return netip.Addr{}
}

// ParseBSDRoute reads "gateway: 10.0.10.1" from route -n get default.
func ParseBSDRoute(out string) netip.Addr {
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), ":")
		if ok && k == "gateway" {
			if ip, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil {
				return ip
			}
		}
	}
	return netip.Addr{}
}

// ParseWindowsRoute reads the first 0.0.0.0/0 row of route print -4.
func ParseWindowsRoute(out string) netip.Addr {
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) >= 3 && f[0] == "0.0.0.0" && f[1] == "0.0.0.0" {
			if ip, err := netip.ParseAddr(f[2]); err == nil && ip.Is4() {
				return ip
			}
		}
	}
	return netip.Addr{}
}

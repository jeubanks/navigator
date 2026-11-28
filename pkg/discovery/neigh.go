package discovery

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/jeubanks/navigator/pkg/topology"
)

// NeighborEntry is one complete entry of this machine's ARP table.
type NeighborEntry struct {
	IP        netip.Addr
	MAC       string // normalised, lower case with colons
	Interface string
}

// ReadNeighbors reads this machine's ARP table without privileges:
// /proc/net/arp on Linux, "arp -an" on macOS and the BSDs, "arp -a" on
// Windows. Incomplete, broadcast and multicast entries are left out.
func ReadNeighbors(ctx context.Context) ([]NeighborEntry, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	switch runtime.GOOS {
	case "linux", "android":
		b, err := os.ReadFile("/proc/net/arp")
		if err != nil {
			return nil, err
		}
		return ParseProcNetARP(string(b)), nil
	case "windows":
		out, err := exec.CommandContext(ctx, "arp", "-a").Output()
		if err != nil {
			return nil, err
		}
		return ParseWindowsARP(string(out)), nil
	default:
		out, err := exec.CommandContext(ctx, "arp", "-an").Output()
		if err != nil {
			return nil, err
		}
		return ParseBSDARP(string(out)), nil
	}
}

// ParseProcNetARP reads Linux /proc/net/arp.
func ParseProcNetARP(s string) []NeighborEntry {
	var out []NeighborEntry
	for i, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if i == 0 || len(f) < 6 || f[2] == "0x0" {
			continue
		}
		out = appendEntry(out, f[0], f[3], f[5])
	}
	return out
}

// ParseBSDARP reads "arp -an" from macOS and the BSDs:
//
//	? (10.0.10.1) at 4c:5e:c:12:34:56 on en0 ifscope [ethernet]
func ParseBSDARP(s string) []NeighborEntry {
	var out []NeighborEntry
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 || f[2] != "at" {
			continue
		}
		ip := strings.Trim(f[1], "()")
		ifname := ""
		for i := 4; i+1 < len(f); i++ {
			if f[i] == "on" {
				ifname = f[i+1]
				break
			}
		}
		out = appendEntry(out, ip, f[3], ifname)
	}
	return out
}

// ParseWindowsARP reads "arp -a" from Windows. The interface is named by
// its address, as arp prints it.
func ParseWindowsARP(s string) []NeighborEntry {
	var out []NeighborEntry
	ifname := ""
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && strings.HasSuffix(f[0], ":") && strings.EqualFold(f[0], "Interface:") {
			ifname = f[1]
			continue
		}
		if len(f) < 3 {
			continue
		}
		out = appendEntry(out, f[0], f[1], ifname)
	}
	return out
}

func appendEntry(out []NeighborEntry, ip, mac, ifname string) []NeighborEntry {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is4() || a.IsMulticast() {
		return out
	}
	m := padMAC(mac)
	if m == "" || m == "ff:ff:ff:ff:ff:ff" || m == "00:00:00:00:00:00" || strings.HasPrefix(m, "01:00:5e") {
		return out
	}
	return append(out, NeighborEntry{IP: a, MAC: m, Interface: ifname})
}

// padMAC normalises a MAC, including the macOS form that drops leading
// zeros ("4c:5e:c:12:34:56").
func padMAC(s string) string {
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == ':' || r == '-' })
	if len(parts) == 6 {
		for i, p := range parts {
			if len(p) == 1 {
				parts[i] = "0" + p
			}
		}
		s = strings.Join(parts, ":")
	}
	return topology.NormalizeMAC(s)
}

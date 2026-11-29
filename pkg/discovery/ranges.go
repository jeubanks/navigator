package discovery

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// MaxSweep is the most addresses one sweep accepts without --yes.
const MaxSweep = 4096

// hardMaxSweep is the most addresses one sweep ever expands to (a /16).
const hardMaxSweep = 1 << 16

// Range is one sweep range as the user wrote it, with the addresses it
// covers and the prefixes that cover exactly those (for the crawl scope).
type Range struct {
	Spec     string         `json:"spec" yaml:"spec"`
	Prefixes []netip.Prefix `json:"prefixes" yaml:"prefixes"`
	Addrs    []netip.Addr   `json:"-" yaml:"-"`
	// From is the local interface an "auto" range came from.
	From string `json:"from,omitempty" yaml:"from,omitempty"`
}

// ParseRanges expands sweep ranges: a CIDR (10.0.10.0/24), a dash range
// (10.0.10.1-50 or 10.0.10.1-10.0.10.50), a single address, "auto" for
// the subnet of each local interface (local supplies them), or
// "auto:<interface>" for one interface's subnets. Only IPv4 is
// swept. A CIDR's network and broadcast addresses are left out.
func ParseRanges(specs []string, local func() ([]LocalNet, error)) ([]Range, error) {
	var out []Range
	total := 0
	for _, spec := range specs {
		for _, s := range strings.Split(spec, ",") {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			var rs []Range
			if kw, iface, _ := strings.Cut(s, ":"); strings.EqualFold(kw, "auto") {
				if local == nil {
					return nil, errors.New("auto: no local interfaces")
				}
				nets, err := local()
				if err != nil {
					return nil, fmt.Errorf("auto: %w", err)
				}
				if iface != "" {
					nets = slices.DeleteFunc(slices.Clone(nets), func(n LocalNet) bool { return n.Interface != iface })
				}
				nets = UniqueNets(nets)
				if len(nets) == 0 {
					if iface != "" {
						return nil, fmt.Errorf("%s: no IPv4 subnet on interface %s", s, iface)
					}
					return nil, errors.New("auto: no IPv4 interface with a subnet to sweep")
				}
				for _, n := range nets {
					r, err := prefixRange(n.Prefix.String(), n.Prefix)
					if err != nil {
						return nil, err
					}
					r.Spec, r.From = s, n.Interface
					rs = append(rs, r)
				}
			} else {
				r, err := parseRange(s)
				if err != nil {
					return nil, err
				}
				rs = append(rs, r)
			}
			for _, r := range rs {
				total += len(r.Addrs)
				if total > hardMaxSweep {
					return nil, fmt.Errorf("%s: more than %d addresses; sweep a smaller range", s, hardMaxSweep)
				}
				out = append(out, r)
			}
		}
	}
	return out, nil
}

func parseRange(s string) (Range, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return Range{}, fmt.Errorf("range %q: %w", s, err)
		}
		return prefixRange(s, p)
	}
	if lo, hi, ok := strings.Cut(s, "-"); ok {
		a, err := netip.ParseAddr(strings.TrimSpace(lo))
		if err != nil || !a.Is4() {
			return Range{}, fmt.Errorf("range %q: want an IPv4 start address", s)
		}
		hi = strings.TrimSpace(hi)
		var b netip.Addr
		if n, err := strconv.Atoi(hi); err == nil {
			if n < 0 || n > 255 {
				return Range{}, fmt.Errorf("range %q: last octet %d out of range", s, n)
			}
			a4 := a.As4()
			a4[3] = byte(n)
			b = netip.AddrFrom4(a4)
		} else if b, err = netip.ParseAddr(hi); err != nil || !b.Is4() {
			return Range{}, fmt.Errorf("range %q: want an IPv4 end address or last octet", s)
		}
		if b.Less(a) {
			return Range{}, fmt.Errorf("range %q: end is before start", s)
		}
		r := Range{Spec: s}
		for x := a; ; x = x.Next() {
			r.Addrs = append(r.Addrs, x)
			if len(r.Addrs) > hardMaxSweep {
				return Range{}, fmt.Errorf("range %q: more than %d addresses", s, hardMaxSweep)
			}
			if x == b {
				break
			}
		}
		r.Prefixes = rangePrefixes(a, b)
		return r, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return Range{}, fmt.Errorf("range %q is not an address, CIDR, dash range or auto", s)
	}
	if !a.Is4() {
		return Range{}, fmt.Errorf("range %q: only IPv4 is swept", s)
	}
	return Range{Spec: s, Prefixes: []netip.Prefix{netip.PrefixFrom(a, 32)}, Addrs: []netip.Addr{a}}, nil
}

func prefixRange(spec string, p netip.Prefix) (Range, error) {
	if !p.Addr().Is4() {
		return Range{}, fmt.Errorf("range %q: only IPv4 is swept", spec)
	}
	p = p.Masked()
	if p.Bits() < 16 {
		return Range{}, fmt.Errorf("range %q: wider than a /16; sweep smaller ranges", spec)
	}
	r := Range{Spec: spec, Prefixes: []netip.Prefix{p}}
	for a := p.Addr(); p.Contains(a); a = a.Next() {
		r.Addrs = append(r.Addrs, a)
	}
	if p.Bits() <= 30 && len(r.Addrs) > 2 {
		r.Addrs = r.Addrs[1 : len(r.Addrs)-1] // network and broadcast
	}
	return r, nil
}

// UniqueNets keeps the first interface of each subnet (two interfaces,
// for example wired and Wi-Fi, can sit on the same one).
func UniqueNets(nets []LocalNet) []LocalNet {
	var out []LocalNet
	for _, n := range nets {
		if !slices.ContainsFunc(out, func(x LocalNet) bool { return x.Prefix == n.Prefix }) {
			out = append(out, n)
		}
	}
	return out
}

// rangePrefixes returns the fewest prefixes that cover a..b exactly.
func rangePrefixes(a, b netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for {
		bits := 32
		for bits > 0 {
			p := netip.PrefixFrom(a, bits-1).Masked()
			if p.Addr() != a || lastOf(p).Compare(b) > 0 {
				break
			}
			bits--
		}
		p := netip.PrefixFrom(a, bits)
		out = append(out, p)
		end := lastOf(p)
		if end == b || !end.Next().IsValid() {
			return out
		}
		a = end.Next()
	}
}

// lastOf is the last address of an IPv4 prefix.
func lastOf(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	v := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	v |= uint32(1)<<(32-p.Bits()) - 1
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// Addrs returns every address of rs once, in order, leaving out those in
// skip.
func Addrs(rs []Range, skip Scope) []netip.Addr {
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, r := range rs {
		for _, a := range r.Addrs {
			if seen[a] || skip.Contains(a.String()) {
				continue
			}
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

// Prefixes returns the prefixes of rs, for the crawl scope.
func Prefixes(rs []Range) Scope {
	var out Scope
	for _, r := range rs {
		for _, p := range r.Prefixes {
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

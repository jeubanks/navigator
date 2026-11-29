package netfs

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// Export is one path exported to one client (host, network, netgroup or
// wildcard), with its options.
type Export struct {
	Path    string            `json:"path"`
	Client  string            `json:"client"`
	Options map[string]string `json:"options"`
}

// Has reports whether an option is set.
func (e Export) Has(opt string) bool {
	_, ok := e.Options[opt]
	return ok
}

// Key identifies the export for comparisons.
func (e Export) Key() string { return e.Path + " " + e.Client }

// Prefix returns the client as a network, for CIDR and address clients.
func (e Export) Prefix() (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(e.Client); err == nil {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(e.Client); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	// a.b.c.d/255.255.0.0
	if ip, mask, ok := strings.Cut(e.Client, "/"); ok {
		a, err1 := netip.ParseAddr(ip)
		m, err2 := netip.ParseAddr(mask)
		if err1 == nil && err2 == nil && a.Is4() && m.Is4() {
			b := m.As4()
			bits := 0
			for _, x := range b {
				for x&0x80 != 0 {
					bits++
					x <<= 1
				}
			}
			return netip.PrefixFrom(a, bits).Masked(), true
		}
	}
	return netip.Prefix{}, false
}

// World reports whether the export is open to everyone: "*", an empty
// client, or 0.0.0.0/0.
func (e Export) World() bool {
	if e.Client == "*" || e.Client == "" {
		return true
	}
	p, ok := e.Prefix()
	return ok && p.Bits() == 0
}

// ParseEtab reads /var/lib/nfs/etab: the exports the kernel serves, one
// "path<TAB>client(options)" per line with every option resolved.
func ParseEtab(s string) []Export {
	var out []Export
	for _, line := range strings.Split(s, "\n") {
		path, rest, ok := strings.Cut(strings.TrimSpace(line), "\t")
		if !ok {
			continue
		}
		out = append(out, parseClients(unescape(path), []string{strings.TrimSpace(rest)}, nil)...)
	}
	return out
}

// ParseExports reads /etc/exports syntax: a path (quoted if it has
// spaces, or with octal escapes such as \040 as etab writes them), an
// optional "-defaults", then clients with options in parentheses;
// backslash continues a line.
func ParseExports(s string) []Export {
	var out []Export
	s = strings.ReplaceAll(s, "\\\n", " ")
	for _, line := range strings.Split(s, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		f := splitExportLine(line)
		if len(f) == 0 {
			continue
		}
		path, rest := f[0], f[1:]
		var defaults map[string]string
		if len(rest) > 0 && strings.HasPrefix(rest[0], "-") {
			defaults = parseOptions(strings.TrimPrefix(rest[0], "-"))
			rest = rest[1:]
		}
		if len(rest) == 0 {
			rest = []string{"*"} // a path alone is exported to everyone
		}
		out = append(out, parseClients(unescape(path), rest, defaults)...)
	}
	return out
}

func splitExportLine(line string) []string {
	var out []string
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, `"`) {
		if end := strings.Index(line[1:], `"`); end >= 0 {
			out = append(out, line[1:end+1])
			line = line[end+2:]
		}
	}
	return append(out, strings.Fields(line)...)
}

func parseClients(path string, fields []string, defaults map[string]string) []Export {
	var out []Export
	for _, f := range fields {
		client, opts := f, ""
		if i := strings.IndexByte(f, '('); i >= 0 {
			client, opts = f[:i], strings.TrimSuffix(f[i+1:], ")")
		}
		if client == "" {
			client = "*"
		}
		o := map[string]string{}
		for k, v := range defaults {
			o[k] = v
		}
		for k, v := range parseOptions(opts) {
			o[k] = v
		}
		out = append(out, Export{Path: path, Client: client, Options: o})
	}
	return out
}

// PseudoRoot is the path of the export marked fsid=0 (or fsid=root), the
// root of the NFSv4 namespace that v4 clients' paths are relative to; ""
// when no export is.
func PseudoRoot(exports []Export) string {
	for _, e := range exports {
		if f, ok := e.Options["fsid"]; ok && (f == "0" || f == "root") {
			return e.Path
		}
	}
	return ""
}

// ParseVersions reads /proc/fs/nfsd/versions: "+3 +4 +4.1 +4.2 -2".
func ParseVersions(s string) map[string]bool {
	out := map[string]bool{}
	for _, f := range strings.Fields(s) {
		if len(f) > 1 && (f[0] == '+' || f[0] == '-') {
			out[f[1:]] = f[0] == '+'
		}
	}
	return out
}

// Pool is one line of /proc/fs/nfsd/pool_stats.
type Pool struct {
	Packets, Enqueued, Woken, TimedOut int64
}

// Waited is how many times a request found no idle thread to wake.
func (p Pool) Waited() int64 { return max(0, p.Enqueued-p.Woken) }

// ParsePoolStats adds up every pool.
func ParsePoolStats(s string) (Pool, bool) {
	var t Pool
	found := false
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		n := fieldsInt(strings.Join(f[1:5], " "))
		t.Packets += n[0]
		t.Enqueued += n[1]
		t.Woken += n[2]
		t.TimedOut += n[3]
		found = true
	}
	return t, found
}

// NfsdThreads reads the thread count from /proc/net/rpc/nfsd's "th" line.
func NfsdThreads(s string) int {
	for _, line := range strings.Split(s, "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "th" {
			n, _ := strconv.Atoi(f[1])
			return n
		}
	}
	return 0
}

// Diff returns the exports in a and not in b, by Key.
func Diff(a, b []Export) []string {
	in := map[string]bool{}
	for _, e := range b {
		in[e.Key()] = true
	}
	var out []string
	seen := map[string]bool{}
	for _, e := range a {
		if !in[e.Key()] && !seen[e.Key()] {
			out = append(out, e.Key())
			seen[e.Key()] = true
		}
	}
	sort.Strings(out)
	return out
}

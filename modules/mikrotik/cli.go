package mikrotik

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/jeubanks/navigator/pkg/transport"
)

// cliSource reads RouterOS over SSH with print commands only. On v7.13 and
// later it asks the device for JSON with :serialize; older releases
// (including v6) fall back to parsing "print terse".
type cliSource struct {
	tr transport.Transport

	once  sync.Once
	terse bool
	first string // JSON identity output from detect
}

func (*cliSource) name() string { return "ssh" }

// singletons are menus that hold one item: v7 reads them with "get", which
// returns every property, and v6 prints them as "key: value" lines.
var singletons = map[string]bool{
	pIdentity: true, pResource: true, pRouterboard: true, pDiscovery: true,
	pClock: true, pNTPClient: true,
}

// menu turns a REST path into CLI words: /interface/bridge/host becomes
// "/interface bridge host", which v6 and v7 both accept.
func menu(path string) string {
	path, _, _ = strings.Cut(path, "?")
	parts := strings.Split(strings.Trim(path, "/"), "/")
	return "/" + strings.Join(parts, " ")
}

// jsonCommand is the v7 command for path.
func jsonCommand(path string) string {
	switch path {
	case pIfStats:
		return ":put [:serialize to=json [/interface print stats-detail as-value]]"
	case pEthStats:
		return ":put [:serialize to=json [/interface ethernet print stats as-value]]"
	}
	if singletons[path] {
		return ":put [:serialize to=json [" + menu(path) + " get]]"
	}
	return ":put [:serialize to=json [" + menu(path) + " print detail as-value" + where(path) + "]]"
}

// where turns a path's query into a CLI filter.
func where(path string) string {
	if strings.HasSuffix(path, noBGP) {
		return " where !bgp"
	}
	return ""
}

// terseCommand is the v6 command for path.
func terseCommand(path string) string {
	switch path {
	case pIfStats:
		return "/interface print stats-detail terse without-paging"
	case pEthStats:
		return "/interface ethernet print stats terse without-paging"
	}
	if singletons[path] || path == pHealth {
		return menu(path) + " print without-paging"
	}
	return menu(path) + " print terse without-paging" + where(path)
}

// bondCommand reads the LACP state of a bond's members (v7 JSON only).
func bondCommand(bond string) string {
	return `:put [:serialize to=json [/interface bonding monitor-slaves bond="` + quoteCLI(bond) + `" once as-value]]`
}

// ethMonitorCommand reads the negotiated rate and duplex of the named
// ethernet ports once (v7 JSON only).
func ethMonitorCommand(ports []string) string {
	q := make([]string, len(ports))
	for i, p := range ports {
		q[i] = quoteCLI(p)
	}
	return `:put [:serialize to=json [/interface ethernet monitor "` + strings.Join(q, ",") + `" once as-value]]`
}

// monitorEthernet implements ethMonitor. It needs v7 JSON output.
func (c *cliSource) monitorEthernet(ctx context.Context, ports []string) ([]record, error) {
	c.detect(ctx)
	if c.terse {
		return nil, errors.New("port rate and duplex need RouterOS v7.13 or later")
	}
	out, err := c.run(ctx, ethMonitorCommand(ports))
	if err != nil {
		return nil, err
	}
	if e := cliError(out); e != nil {
		return nil, e
	}
	return decodeRecords([]byte(strings.TrimSpace(out)))
}

// quoteCLI escapes a string for a double-quoted RouterOS CLI value.
func quoteCLI(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`).Replace(s)
}

// monitorBond implements bondMonitor. It needs v7 JSON output.
func (c *cliSource) monitorBond(ctx context.Context, bond string) ([]record, error) {
	c.detect(ctx)
	if c.terse {
		return nil, errors.New("LACP member state needs RouterOS v7.13 or later")
	}
	out, err := c.run(ctx, bondCommand(bond))
	if err != nil {
		return nil, err
	}
	if e := cliError(out); e != nil {
		return nil, e
	}
	return decodeRecords([]byte(strings.TrimSpace(out)))
}

// cliError reports RouterOS console errors, which arrive on stdout with
// exit status 0.
func cliError(out string) error {
	s := strings.TrimSpace(out)
	for _, p := range []string{"bad command name", "no such item", "expected ", "syntax error", "input does not match", "failure:", "invalid value"} {
		if strings.HasPrefix(s, p) {
			return errors.New(firstLine(s))
		}
	}
	return nil
}

func (c *cliSource) run(ctx context.Context, cmd string) (string, error) {
	res, err := c.tr.Run(ctx, cmd)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		msg := firstLine(res.Stderr)
		if msg == "" {
			msg = firstLine(res.Stdout)
		}
		return "", fmt.Errorf("%s: exit %d: %s", cmd, res.ExitCode, msg)
	}
	return res.Stdout, nil
}

// detect picks JSON or terse mode from the first command.
func (c *cliSource) detect(ctx context.Context) {
	c.once.Do(func() {
		out, err := c.run(ctx, jsonCommand(pIdentity))
		if err == nil && cliError(out) == nil && strings.HasPrefix(strings.TrimSpace(out), "{") {
			c.first = out
			return
		}
		c.terse = true
	})
}

// get implements source.
func (c *cliSource) get(ctx context.Context, path string) ([]record, error) {
	c.detect(ctx)
	if !c.terse {
		if path == pIdentity && c.first != "" {
			return decodeRecords([]byte(strings.TrimSpace(c.first)))
		}
		out, err := c.run(ctx, jsonCommand(path))
		if err != nil {
			return nil, err
		}
		if e := cliError(out); e != nil {
			if strings.HasPrefix(e.Error(), "bad command name") || strings.HasPrefix(e.Error(), "no such item") {
				return nil, errNotFound
			}
			return nil, e
		}
		return decodeRecords([]byte(strings.TrimSpace(out)))
	}
	out, err := c.run(ctx, terseCommand(path))
	if err != nil {
		return nil, err
	}
	if e := cliError(out); e != nil {
		if strings.HasPrefix(e.Error(), "bad command name") {
			return nil, errNotFound
		}
		return nil, e
	}
	if singletons[path] || path == pHealth {
		return []record{parseKeyValueLines(out)}, nil
	}
	return parseTerse(out, flagsFor(path)), nil
}

// parseKeyValueLines parses "print" output of a one-item menu:
//
//	uptime: 3d4h
//	version: 6.49.10 (long-term)
func parseKeyValueLines(out string) record {
	r := record{}
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(strings.TrimRight(l, "\r")), ":")
		if !ok || k == "" || strings.ContainsAny(k, " \t") {
			continue
		}
		r[k] = strings.Trim(strings.TrimSpace(v), `"`)
	}
	return r
}

// Flag letters of "print terse" per menu; letters not listed are ignored.
var (
	commonFlags = map[rune]string{'X': "disabled", 'D': "dynamic", 'R': "running", 'I': "invalid", 'S': "slave"}
	menuFlags   = map[string]map[rune]string{
		pBridgeHost: {'X': "disabled", 'I': "invalid", 'D': "dynamic", 'L': "local", 'E': "external"},
		pBridgePort: {'X': "disabled", 'I': "inactive", 'D': "dynamic", 'H': "hw-offload"},
		pRoute: {
			'X': "disabled", 'A': "active", 'D': "dynamic", 'C': "connect", 'S': "static",
			'B': "blackhole", 'U': "unreachable", 'P': "prohibit",
		},
		pARP: {'X': "disabled", 'I': "invalid", 'H': "dhcp", 'D': "dynamic", 'P': "published", 'C': "complete"},
	}
)

func flagsFor(path string) map[rune]string {
	if f, ok := menuFlags[path]; ok {
		return f
	}
	return commonFlags
}

// parseTerse parses "print terse" output: one item per line, an index,
// optional flag letters, then key=value pairs with quoted values where
// needed. Flags become "true" properties, so records match the REST form.
func parseTerse(out string, flags map[rune]string) []record {
	var rs []record
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(strings.TrimRight(l, "\r"))
		if l == "" || strings.HasPrefix(l, "Flags:") || strings.HasPrefix(l, "Columns:") {
			continue
		}
		toks := splitTerse(l)
		if len(toks) == 0 || !isIndex(toks[0]) {
			continue
		}
		r := record{".id": "*" + toks[0]}
		for _, f := range flags {
			r[f] = "false"
		}
		for _, tok := range toks[1:] {
			k, v, ok := strings.Cut(tok, "=")
			if !ok {
				for _, ch := range tok {
					if name, ok := flags[ch]; ok {
						r[name] = "true"
					}
				}
				continue
			}
			r[k] = v
		}
		rs = append(rs, r)
	}
	return rs
}

func isIndex(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// splitTerse splits on spaces outside double quotes and removes the quotes
// (with \" and \\ escapes) from values.
func splitTerse(l string) []string {
	var toks []string
	var b strings.Builder
	inQ, have := false, false
	for i := 0; i < len(l); i++ {
		c := l[i]
		switch {
		case c == '\\' && inQ && i+1 < len(l):
			i++
			b.WriteByte(l[i])
		case c == '"':
			inQ, have = !inQ, true
		case c == ' ' && !inQ:
			if have || b.Len() > 0 {
				toks = append(toks, b.String())
				b.Reset()
				have = false
			}
		default:
			b.WriteByte(c)
		}
	}
	if have || b.Len() > 0 {
		toks = append(toks, b.String())
	}
	return toks
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

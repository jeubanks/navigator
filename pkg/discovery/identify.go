package discovery

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"html"
	"io"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jeubanks/navigator/pkg/transport/snmp"
)

// maxHTTP caps how much of an HTTP reply nav reads.
const maxHTTP = 16 << 10

var titleRE = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// identify reads HTTP, TLS and reverse DNS for a host that is up.
func identify(ctx context.Context, h *hostState, opt Options, lim *Limiter) {
	timeout := max(2*opt.Timing.Timeout, 2*time.Second)
	if slices.Contains(h.OpenPorts, 80) && lim.Wait(ctx) == nil {
		h.HTTP = httpInfo(ctx, opt, h.Address, 80, timeout)
	}
	if slices.Contains(h.OpenPorts, 443) && lim.Wait(ctx) == nil {
		h.TLSName = tlsName(ctx, opt, h.Address, 443, timeout)
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if names, err := opt.LookupPTR(rctx, h.Address); err == nil && len(names) > 0 {
		h.DNSName = strings.TrimSuffix(names[0], ".")
	}
}

// httpInfo sends GET / and returns "Server header; title".
func httpInfo(ctx context.Context, opt Options, addr string, port int, timeout time.Duration) string {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c, err := opt.Dial(cctx, "tcp", net.JoinHostPort(addr, fmt.Sprint(port)))
	if err != nil {
		return ""
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(timeout))
	host := addr
	if a, err := netip.ParseAddr(addr); err == nil && a.Is6() {
		host = "[" + addr + "]"
	}
	if _, err := fmt.Fprintf(c, "GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: nav-discover\r\nAccept: text/html\r\nConnection: close\r\n\r\n", host); err != nil {
		return ""
	}
	return parseHTTP(io.LimitReader(c, maxHTTP))
}

// parseHTTP returns the Server header and page title of a raw reply.
func parseHTTP(r io.Reader) string {
	br := bufio.NewReader(r)
	status, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(status, "HTTP/") {
		return ""
	}
	server := ""
	for {
		l, err := br.ReadString('\n')
		l = strings.TrimSpace(l)
		if l == "" || err != nil {
			break
		}
		if k, v, ok := strings.Cut(l, ":"); ok && strings.EqualFold(k, "server") {
			server = strings.TrimSpace(v)
		}
	}
	body, _ := io.ReadAll(br)
	title := ""
	if m := titleRE.FindSubmatch(body); m != nil {
		title = strings.Join(strings.Fields(html.UnescapeString(string(m[1]))), " ")
		if len(title) > 80 {
			title = title[:80]
		}
	}
	switch {
	case server != "" && title != "":
		return server + "; " + title
	case server != "":
		return server
	case title != "":
		return title
	}
	// Say at least what it answered: "HTTP 401".
	if f := strings.Fields(status); len(f) >= 2 {
		return "HTTP " + f[1]
	}
	return ""
}

// tlsName returns the certificate's common name or first SAN.
func tlsName(ctx context.Context, opt Options, addr string, port int, timeout time.Duration) string {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	raw, err := opt.Dial(cctx, "tcp", net.JoinHostPort(addr, fmt.Sprint(port)))
	if err != nil {
		return ""
	}
	defer func() { _ = raw.Close() }()
	_ = raw.SetDeadline(time.Now().Add(timeout))
	// Only the certificate's name is read; nothing is trusted or sent.
	c := tls.Client(raw, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // identification only
	if err := c.HandshakeContext(cctx); err != nil {
		return ""
	}
	certs := c.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return ""
	}
	if cn := certs[0].Subject.CommonName; cn != "" {
		return cn
	}
	if len(certs[0].DNSNames) > 0 {
		return certs[0].DNSNames[0]
	}
	return ""
}

// System group OIDs.
const (
	oidSysDescr    = "1.3.6.1.2.1.1.1.0"
	oidSysObjectID = "1.3.6.1.2.1.1.2.0"
	oidSysName     = "1.3.6.1.2.1.1.5.0"
	oidSysServices = "1.3.6.1.2.1.1.7.0"
)

// SNMPGet is the real SNMPProbe: one v2c GET of the system group with
// the community resolve returns for ref, one retry.
func SNMPGet(resolve func(ref string) (string, error)) SNMPProbe {
	return func(ctx context.Context, addr netip.Addr, ref string, timeout time.Duration) (*SNMPInfo, error) {
		community, err := resolve(ref)
		if err != nil {
			return nil, err
		}
		c, err := snmp.Dial(ctx, snmp.Config{Address: addr.String(), Version: snmp.V2c, Community: community, Timeout: timeout, Retries: 1})
		if err != nil {
			return nil, err
		}
		defer func() { _ = c.Close() }()
		pdus, err := c.Get(ctx, oidSysDescr, oidSysObjectID, oidSysName, oidSysServices)
		if err != nil {
			return nil, nil //nolint:nilerr // no answer: not an SNMP agent for this community
		}
		info := &SNMPInfo{}
		for _, p := range pdus {
			if p.Missing() {
				continue
			}
			switch strings.TrimPrefix(p.OID, ".") {
			case oidSysDescr:
				info.Descr = strings.Join(strings.Fields(p.String()), " ")
			case oidSysObjectID:
				info.ObjectID = strings.TrimPrefix(p.String(), ".")
			case oidSysName:
				info.Name = p.String()
			case oidSysServices:
				info.Services = int(p.Number())
			}
		}
		if info.Descr == "" && info.ObjectID == "" && info.Name == "" {
			return nil, nil
		}
		return info, nil
	}
}

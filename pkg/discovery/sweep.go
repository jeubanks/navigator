package discovery

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jeubanks/navigator/pkg/discovery/mndp"
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/topology"
)

// DefaultPorts are the TCP ports a sweep probes. The first three decide
// whether a host is up; the rest are only tried on hosts that are.
var DefaultPorts = []int{22, 80, 443, 8291, 8728, 8729, 445, 3389, 6443, 10250}

// livenessPorts is how many of the probe ports are tried on every
// address. A refused connection proves a host is up as well as an open
// one, and the ARP table catches hosts that answer neither.
const livenessPorts = 3

// knownPorts are ports whose service is known, so no banner is read
// unless it is SSH.
var knownPorts = map[int]string{
	22: "ssh", 80: "http", 443: "https", 8291: "winbox", 8728: "routeros-api", 8729: "routeros-api-ssl",
	445: "smb", 3389: "rdp", 6443: "kubernetes-api", 10250: "kubelet", 161: "snmp",
}

// Timing is a sweep speed profile.
type Timing struct {
	Name        string        `json:"name" yaml:"name"`
	Concurrency int           `json:"concurrency" yaml:"concurrency"`
	Timeout     time.Duration `json:"timeout" yaml:"timeout"`
	Retries     int           `json:"retries" yaml:"retries"`
	// Rate caps new probes (TCP connects, ICMP echoes, SNMP requests) per
	// second, across the whole sweep.
	Rate int `json:"rate" yaml:"rate"`
}

// Timing profiles. Balanced is the default; cautious is for production
// networks and slow links.
var (
	Cautious   = Timing{Name: "cautious", Concurrency: 32, Timeout: 1500 * time.Millisecond, Retries: 2, Rate: 50}
	Balanced   = Timing{Name: "balanced", Concurrency: 128, Timeout: 800 * time.Millisecond, Retries: 1, Rate: 200}
	Aggressive = Timing{Name: "aggressive", Concurrency: 512, Timeout: 300 * time.Millisecond, Retries: 0, Rate: 1000}
)

// ParseTiming names a profile; empty is balanced.
func ParseTiming(s string) (Timing, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "balanced":
		return Balanced, nil
	case "cautious":
		return Cautious, nil
	case "aggressive":
		return Aggressive, nil
	}
	return Timing{}, fmt.Errorf("timing %q: want cautious, balanced or aggressive", s)
}

// Host is one device a sweep found, with what it said about itself.
// Fields it did not answer are empty.
type Host struct {
	Address string `json:"address" yaml:"address"`
	MAC     string `json:"mac,omitempty" yaml:"mac,omitempty"`
	// Name is the best name known: MNDP identity, SNMP sysName, else the
	// reverse DNS name without its domain.
	Name    string `json:"name,omitempty" yaml:"name,omitempty"`
	DNSName string `json:"dns_name,omitempty" yaml:"dns_name,omitempty"`
	// Self is this machine.
	Self bool `json:"self,omitempty" yaml:"self,omitempty"`
	// Gateway is this machine's default gateway.
	Gateway bool `json:"gateway,omitempty" yaml:"gateway,omitempty"`
	// InRange is false for a device heard over MNDP whose address is not
	// in the swept ranges: nav did not probe it.
	InRange bool `json:"in_range" yaml:"in_range"`
	// Methods say how nav knows it is there: tcp, icmp, arp, mndp, snmp.
	Methods   []string      `json:"methods" yaml:"methods"`
	OpenPorts []int         `json:"open_ports,omitempty" yaml:"open_ports,omitempty"`
	RTT       time.Duration `json:"rtt,omitempty" yaml:"rtt,omitempty"`

	SSHBanner string `json:"ssh_banner,omitempty" yaml:"ssh_banner,omitempty"`
	SSHPort   int    `json:"ssh_port,omitempty" yaml:"ssh_port,omitempty"`
	HTTP      string `json:"http,omitempty" yaml:"http,omitempty"` // Server header and title
	TLSName   string `json:"tls_name,omitempty" yaml:"tls_name,omitempty"`

	SNMP *SNMPInfo          `json:"snmp,omitempty" yaml:"snmp,omitempty"`
	MNDP *mndp.Announcement `json:"mndp,omitempty" yaml:"mndp,omitempty"`

	// Classification: the inventory platform and kind nav would read it
	// with (empty when nav has no module for it), and why.
	Platform string         `json:"platform,omitempty" yaml:"platform,omitempty"`
	Kind     inventory.Kind `json:"kind,omitempty" yaml:"kind,omitempty"`
	Role     topology.Role  `json:"role,omitempty" yaml:"role,omitempty"`
	Vendor   string         `json:"vendor,omitempty" yaml:"vendor,omitempty"`
	Model    string         `json:"model,omitempty" yaml:"model,omitempty"`
	OS       string         `json:"os,omitempty" yaml:"os,omitempty"`
	Version  string         `json:"version,omitempty" yaml:"version,omitempty"`
	Guess    string         `json:"guess,omitempty" yaml:"guess,omitempty"`
}

// SNMPInfo is what an agent said to a sysDescr/sysObjectID/sysName GET.
type SNMPInfo struct {
	Descr    string `json:"descr,omitempty" yaml:"descr,omitempty"`
	ObjectID string `json:"object_id,omitempty" yaml:"object_id,omitempty"`
	Name     string `json:"name,omitempty" yaml:"name,omitempty"`
	Services int    `json:"services,omitempty" yaml:"services,omitempty"`
	// Credential is the reference whose community answered.
	Credential string `json:"credential" yaml:"credential"`
}

// SNMPProbe asks one address for its system group with a credential
// reference. It returns nil, nil when the agent does not answer.
type SNMPProbe func(ctx context.Context, addr netip.Addr, ref string, timeout time.Duration) (*SNMPInfo, error)

// Options configure a sweep.
type Options struct {
	Addrs  []netip.Addr
	Ports  []int // default DefaultPorts
	Timing Timing
	// ICMP also sends one unprivileged echo request to every address,
	// where the OS allows it (macOS; Linux with net.ipv4.ping_group_range).
	ICMP bool
	// Identify reads HTTP Server and title, the TLS certificate name and
	// reverse DNS on hosts that are up. The SSH greeting is always read.
	Identify bool
	// SNMP lists credential references to try, in order, for a v2c
	// sysDescr GET on hosts that are up. Empty sends no SNMP.
	SNMP      []string
	SNMPProbe SNMPProbe
	// MNDP listens on UDP 5678 for the length of the sweep, after sending
	// one refresh request to MNDPRefresh (subnet broadcast addresses).
	MNDP        bool
	MNDPAddr    string // default ":5678"
	MNDPRefresh []netip.AddrPort
	// MNDPWait is the least time to listen (default 3s).
	MNDPWait time.Duration

	Gateway netip.Addr
	Local   map[netip.Addr]bool

	// Hooks, for tests. Nil uses the real network and OS.
	Dial      func(ctx context.Context, network, addr string) (net.Conn, error)
	Neighbors func(ctx context.Context) ([]NeighborEntry, error)
	LookupPTR func(ctx context.Context, addr string) ([]string, error)
	Ping      func(ctx context.Context, addrs []netip.Addr, lim *Limiter, timeout time.Duration) (map[netip.Addr]time.Duration, error)
	// Progress, when set, is told what the sweep is doing.
	Progress func(msg string)
}

// Result is what a sweep found.
type Result struct {
	Hosts     []Host    `json:"hosts" yaml:"hosts"`
	Addresses int       `json:"addresses" yaml:"addresses"`
	Probes    int       `json:"probes" yaml:"probes"`
	Timing    string    `json:"timing" yaml:"timing"`
	Gateway   string    `json:"gateway,omitempty" yaml:"gateway,omitempty"`
	Started   time.Time `json:"started" yaml:"started"`
	Finished  time.Time `json:"finished" yaml:"finished"`
	Warnings  []string  `json:"warnings,omitempty" yaml:"warnings,omitempty"`
}

// Limiter paces probes to a rate per second.
type Limiter struct {
	mu    sync.Mutex
	every time.Duration
	next  time.Time
	count int
}

// NewLimiter allows rate events per second (unlimited when rate <= 0).
func NewLimiter(rate int) *Limiter {
	l := &Limiter{}
	if rate > 0 {
		l.every = time.Second / time.Duration(rate)
	}
	return l
}

// Wait blocks until the next event may start.
func (l *Limiter) Wait(ctx context.Context) error {
	l.mu.Lock()
	l.count++
	now := time.Now()
	if l.next.Before(now) {
		l.next = now
	}
	at := l.next
	l.next = l.next.Add(l.every)
	l.mu.Unlock()
	if d := time.Until(at); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	return ctx.Err()
}

// Count is how many events were let through.
func (l *Limiter) Count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.count
}

type hostState struct {
	Host
	addr    netip.Addr
	probed  map[int]bool
	alive   bool
	methods map[string]bool
}

func (h *hostState) seen(method string) {
	h.alive = true
	h.methods[method] = true
}

// Sweep probes the addresses in opt and returns the hosts that are up.
// It is read-only and unprivileged: TCP connects (a refused connection
// counts as an answer), optional unprivileged ICMP, the OS ARP table,
// the SSH greeting, and with Identify an HTTP GET / and a TLS handshake.
// SNMP is only sent with the credentials opt names.
func Sweep(ctx context.Context, opt Options) (*Result, error) {
	if opt.Timing.Concurrency <= 0 {
		opt.Timing = Balanced
	}
	if len(opt.Ports) == 0 {
		opt.Ports = DefaultPorts
	}
	if opt.Dial == nil {
		d := &net.Dialer{}
		opt.Dial = d.DialContext
	}
	if opt.Neighbors == nil {
		opt.Neighbors = ReadNeighbors
	}
	if opt.LookupPTR == nil {
		opt.LookupPTR = net.DefaultResolver.LookupAddr
	}
	if opt.Ping == nil {
		opt.Ping = Ping
	}
	if opt.MNDPAddr == "" {
		opt.MNDPAddr = fmt.Sprintf(":%d", mndp.Port)
	}
	if opt.MNDPWait <= 0 {
		opt.MNDPWait = 3 * time.Second
	}
	progress := func(f string, a ...any) {
		if opt.Progress != nil {
			opt.Progress(fmt.Sprintf(f, a...))
		}
	}
	res := &Result{Addresses: len(opt.Addrs), Timing: opt.Timing.Name, Started: time.Now().UTC()}
	if opt.Gateway.IsValid() {
		res.Gateway = opt.Gateway.String()
	}
	lim := NewLimiter(opt.Timing.Rate)
	hosts := make([]*hostState, len(opt.Addrs))
	byAddr := map[netip.Addr]*hostState{}
	for i, a := range opt.Addrs {
		hosts[i] = &hostState{Host: Host{Address: a.String(), InRange: true}, addr: a, probed: map[int]bool{}, methods: map[string]bool{}}
		byAddr[a] = hosts[i]
	}

	// MNDP listens for the whole sweep.
	var heard []mndp.Announcement
	var heardMu sync.Mutex
	mndpDone := make(chan struct{})
	mctx, mcancel := context.WithCancel(ctx)
	defer mcancel()
	mndpStart := time.Now()
	if opt.MNDP {
		l, err := mndp.Listen(opt.MNDPAddr)
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("MNDP: cannot listen on UDP %s (%v); is Winbox running? MikroTik devices are found by probes only", opt.MNDPAddr, err))
			close(mndpDone)
		} else {
			if err := l.Refresh(opt.MNDPRefresh); err != nil {
				res.Warnings = append(res.Warnings, "MNDP refresh: "+err.Error())
			}
			go func() {
				defer close(mndpDone)
				_ = l.Run(mctx, func(a mndp.Announcement) {
					heardMu.Lock()
					heard = append(heard, a)
					heardMu.Unlock()
				})
			}()
		}
	} else {
		close(mndpDone)
	}

	if opt.ICMP && len(opt.Addrs) > 0 {
		progress("ping %d addresses", len(opt.Addrs))
		got, err := opt.Ping(ctx, opt.Addrs, lim, opt.Timing.Timeout*2)
		if err != nil {
			res.Warnings = append(res.Warnings, "ICMP: "+err.Error()+"; using TCP and ARP only")
		}
		for a, rtt := range got {
			if h := byAddr[a]; h != nil {
				h.seen("icmp")
				h.RTT = rtt
			}
		}
	}

	live := opt.Ports[:min(livenessPorts, len(opt.Ports))]
	progress("probe %d addresses on TCP %s", len(opt.Addrs), joinInts(live))
	forEach(ctx, hosts, opt.Timing.Concurrency, func(h *hostState) {
		for _, p := range live {
			if probePort(ctx, h, p, opt, lim) {
				return
			}
		}
	})
	arpEmpty := false
	readARP := func() {
		ents, err := opt.Neighbors(ctx)
		if err != nil {
			res.Warnings = append(res.Warnings, "ARP table: "+err.Error())
			return
		}
		arpEmpty = len(ents) == 0
		for _, e := range ents {
			if h := byAddr[e.IP]; h != nil {
				h.MAC = first(h.MAC, e.MAC)
				h.seen("arp")
			}
		}
	}
	readARP()
	for r := 0; r < opt.Timing.Retries; r++ {
		var again []*hostState
		live24 := map[netip.Prefix]bool{}
		for _, h := range hosts {
			if h.alive {
				live24[netip.PrefixFrom(h.addr, 24).Masked()] = true
			}
		}
		for _, h := range hosts {
			if !h.alive && live24[netip.PrefixFrom(h.addr, 24).Masked()] {
				again = append(again, h)
			}
		}
		if len(again) == 0 {
			break
		}
		progress("retry %d silent addresses", len(again))
		forEach(ctx, again, opt.Timing.Concurrency, func(h *hostState) {
			probePort(ctx, h, live[0], opt, lim)
		})
		readARP()
	}

	var up []*hostState
	for _, h := range hosts {
		if h.alive {
			up = append(up, h)
		}
	}
	if arpEmpty && len(up) > 0 {
		res.Warnings = append(res.Warnings, "the ARP table read back empty, so hosts have no MAC unless MNDP gave one "+
			"(on macOS, allow Local Network access for the terminal app in System Settings > Privacy & Security)")
	}
	if len(opt.Ports) > len(live) && len(up) > 0 {
		progress("probe %d hosts that are up on TCP %s", len(up), joinInts(opt.Ports[len(live):]))
	}
	forEach(ctx, up, opt.Timing.Concurrency, func(h *hostState) {
		for _, p := range opt.Ports {
			if !h.probed[p] {
				probePort(ctx, h, p, opt, lim)
			}
		}
		if opt.Identify {
			identify(ctx, h, opt, lim)
		}
	})
	if len(opt.SNMP) > 0 && opt.SNMPProbe != nil && len(up) > 0 {
		progress("SNMP sysDescr on %d hosts", len(up))
		forEach(ctx, up, opt.Timing.Concurrency, func(h *hostState) {
			for _, ref := range opt.SNMP {
				if lim.Wait(ctx) != nil {
					return
				}
				info, err := opt.SNMPProbe(ctx, h.addr, ref, max(2*opt.Timing.Timeout, time.Second))
				if err == nil && info != nil {
					info.Credential = ref
					h.SNMP = info
					h.seen("snmp")
					return
				}
			}
		})
	}

	if opt.MNDP {
		if wait := opt.MNDPWait - time.Since(mndpStart); wait > 0 {
			progress("listen for MNDP")
			select {
			case <-ctx.Done():
			case <-time.After(wait):
			}
		}
	}
	mcancel()
	<-mndpDone

	// MNDP announcements join hosts by address, then MAC; the rest are
	// devices nav did not probe.
	var extra []*hostState
	heardMu.Lock()
	// Announcements that carry a swept address first, so the ones from
	// the same device's other interfaces fold into it.
	slices.SortStableFunc(heard, func(x, y mndp.Announcement) int {
		in := func(a mndp.Announcement) bool {
			ip, err := netip.ParseAddr(a.IPv4)
			return err == nil && byAddr[ip] != nil
		}
		return boolOrder(in(x), in(y))
	})
	for _, a := range heard {
		ip, _ := netip.ParseAddr(a.IPv4)
		h := byAddr[ip]
		if h == nil {
			// The same device announces itself on every interface with
			// discovery on, each with that interface's MAC and address.
			m := topology.NormalizeMAC(a.MAC)
			for _, x := range append(slices.Clone(hosts), extra...) {
				if m != "" && x.MAC == m || a.Identity != "" && x.MNDP != nil && x.MNDP.Identity == a.Identity && x.MNDP.Board == a.Board {
					h = x
					break
				}
			}
		}
		if h == nil {
			if !ip.IsValid() && a.MAC == "" {
				continue
			}
			h = &hostState{Host: Host{Address: a.IPv4}, addr: ip, probed: map[int]bool{}, methods: map[string]bool{}}
			extra = append(extra, h)
			if ip.IsValid() {
				byAddr[ip] = h
			}
		}
		ac := a
		if h.MNDP == nil {
			h.MNDP = &ac
		}
		h.MAC = first(h.MAC, topology.NormalizeMAC(a.MAC))
		h.seen("mndp")
	}
	heardMu.Unlock()

	for _, h := range append(hosts, extra...) {
		if !h.alive {
			continue
		}
		h.Self = opt.Local[h.addr]
		h.Gateway = opt.Gateway.IsValid() && h.addr == opt.Gateway
		for m := range h.methods {
			h.Methods = append(h.Methods, m)
		}
		slices.Sort(h.Methods)
		slices.Sort(h.OpenPorts)
		Classify(&h.Host)
		res.Hosts = append(res.Hosts, h.Host)
	}
	slices.SortFunc(res.Hosts, func(a, b Host) int {
		pa, ea := netip.ParseAddr(a.Address)
		pb, eb := netip.ParseAddr(b.Address)
		if ea != nil || eb != nil {
			return cmp.Or(cmp.Compare(a.Address, b.Address), cmp.Compare(a.MAC, b.MAC))
		}
		return pa.Compare(pb)
	})
	res.Probes = lim.Count()
	res.Finished = time.Now().UTC()
	if err := ctx.Err(); err != nil {
		return res, err
	}
	return res, nil
}

// probePort connects to one port and reports whether the host answered
// (open or refused). It reads the SSH greeting on an open SSH port.
func probePort(ctx context.Context, h *hostState, port int, opt Options, lim *Limiter) bool {
	h.probed[port] = true
	if lim.Wait(ctx) != nil {
		return false
	}
	pctx, cancel := context.WithTimeout(ctx, opt.Timing.Timeout)
	defer cancel()
	start := time.Now()
	c, err := opt.Dial(pctx, "tcp", net.JoinHostPort(h.Address, fmt.Sprint(port)))
	rtt := time.Since(start)
	if err != nil {
		if refused(err) {
			h.seen("tcp")
			if h.RTT == 0 {
				h.RTT = rtt
			}
			return true
		}
		return false
	}
	defer func() { _ = c.Close() }()
	h.seen("tcp")
	if h.RTT == 0 {
		h.RTT = rtt
	}
	h.OpenPorts = append(h.OpenPorts, port)
	if _, known := knownPorts[port]; port == 22 || !known {
		_ = c.SetReadDeadline(time.Now().Add(max(opt.Timing.Timeout, time.Second)))
		if b := readLine(c, 256); strings.HasPrefix(b, "SSH-") && h.SSHBanner == "" {
			h.SSHBanner, h.SSHPort = b, port
		}
	}
	return true
}

func refused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(strings.ToLower(err.Error()), "refused")
}

// readLine reads up to n bytes or the first line, whichever is first.
func readLine(c net.Conn, n int) string {
	buf := make([]byte, n)
	got := 0
	for got < n {
		k, err := c.Read(buf[got:])
		got += k
		if i := slices.Index(buf[:got], '\n'); i >= 0 {
			return strings.TrimSpace(string(buf[:i]))
		}
		if err != nil {
			break
		}
	}
	return strings.TrimSpace(strings.ToValidUTF8(string(buf[:got]), ""))
}

func forEach(ctx context.Context, hs []*hostState, conc int, fn func(*hostState)) {
	sem := make(chan struct{}, max(conc, 1))
	var wg sync.WaitGroup
	for _, h := range hs {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(h *hostState) {
			defer func() { <-sem; wg.Done() }()
			fn(h)
		}(h)
	}
	wg.Wait()
}

func joinInts(ps []int) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = fmt.Sprint(p)
	}
	return strings.Join(s, ",")
}

// BroadcastAddrs returns the MNDP refresh destinations for local subnets.
func BroadcastAddrs(nets []LocalNet) []netip.AddrPort {
	var out []netip.AddrPort
	for _, n := range nets {
		a := lastOf(n.Prefix)
		ap := netip.AddrPortFrom(a, mndp.Port)
		if !slices.Contains(out, ap) {
			out = append(out, ap)
		}
	}
	return out
}

func boolOrder(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}

// Package inventory defines Navigator's targets and the inventory file that
// lists them.
package inventory

import (
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Kind is the broad class of a target.
type Kind string

// Supported target kinds.
const (
	KindHost    Kind = "host"
	KindSwitch  Kind = "switch"
	KindCluster Kind = "cluster"
)

// Valid reports whether k is a known kind.
func (k Kind) Valid() bool {
	switch k {
	case KindHost, KindSwitch, KindCluster:
		return true
	}
	return false
}

// Target is a single system Navigator can talk to.
type Target struct {
	Name     string `json:"name" yaml:"name"`
	Kind     Kind   `json:"kind" yaml:"kind"`
	Platform string `json:"platform,omitempty" yaml:"platform,omitempty"`

	Address   string `json:"address,omitempty" yaml:"address,omitempty"`
	Port      int    `json:"port,omitempty" yaml:"port,omitempty"`
	Transport string `json:"transport,omitempty" yaml:"transport,omitempty"`
	User      string `json:"user,omitempty" yaml:"user,omitempty"`

	// Credentials is a reference (for example "keyring:sw-core" or
	// "env:ROUTEROS_PASSWORD"), never a secret.
	// Over SNMP it is the v2c community, or the v3 auth password.
	Credentials string `json:"credentials,omitempty" yaml:"credentials,omitempty"`

	// BecomeCredentials says where the sudo password comes from when a
	// module needs root: "password" (prompt), "keyring:<name>", or "ssh"
	// (the login password). Empty means passwordless sudo (sudo -n).
	BecomeCredentials string `json:"become_credentials,omitempty" yaml:"become_credentials,omitempty"`

	// Kubeconfig and Context select a Kubernetes cluster.
	Kubeconfig string `json:"kubeconfig,omitempty" yaml:"kubeconfig,omitempty"`
	Context    string `json:"context,omitempty" yaml:"context,omitempty"`

	Groups []string          `json:"groups,omitempty" yaml:"groups,omitempty"`
	Labels map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`

	// Vars holds module-specific settings.
	Vars map[string]any `json:"vars,omitempty" yaml:"vars,omitempty"`
}

// InGroup reports whether the target belongs to group g.
func (t Target) InGroup(g string) bool {
	for _, x := range t.Groups {
		if x == g {
			return true
		}
	}
	return false
}

// Defaults apply to every target that does not set its own value.
type Defaults struct {
	Transport   string `json:"transport,omitempty" yaml:"transport,omitempty"`
	User        string `json:"user,omitempty" yaml:"user,omitempty"`
	Credentials string `json:"credentials,omitempty" yaml:"credentials,omitempty"`
	// BecomeCredentials is the default sudo password reference.
	BecomeCredentials string        `json:"become_credentials,omitempty" yaml:"become_credentials,omitempty"`
	Timeout           time.Duration `json:"timeout,omitempty" yaml:"timeout,omitempty"`
	SSH               SSHSettings   `json:"ssh,omitempty" yaml:"ssh,omitempty"`
}

// SSHSettings tune the SSH transport for the whole inventory. Credentials
// are never set here: the SSH agent, or a target's file:<key path>,
// password or keyring:<name> reference, supplies them.
type SSHSettings struct {
	// Port is used by SSH targets that set no port. Default 22.
	Port int `json:"port,omitempty" yaml:"port,omitempty"`
	// KnownHosts lists known_hosts files. Default: ~/.ssh/known_hosts.
	KnownHosts []string `json:"known_hosts,omitempty" yaml:"known_hosts,omitempty"`
	// ConnectTimeout bounds connect plus handshake. Default 10s.
	ConnectTimeout time.Duration `json:"connect_timeout,omitempty" yaml:"connect_timeout,omitempty"`
	// KeepAlive is the keepalive interval. Default 30s.
	KeepAlive time.Duration `json:"keepalive,omitempty" yaml:"keepalive,omitempty"`
	// MaxSessions caps concurrent commands per connection. Default 8.
	MaxSessions int `json:"max_sessions,omitempty" yaml:"max_sessions,omitempty"`
}

// Inventory is the parsed inventory file.
type Inventory struct {
	Defaults  Defaults  `json:"defaults" yaml:"defaults"`
	Targets   []Target  `json:"targets" yaml:"targets"`
	Discovery Discovery `json:"discovery,omitempty" yaml:"discovery,omitempty"`
}

// Discovery holds the optional settings of nav discover.
type Discovery struct {
	// Networks name parts of the estate. nav discover --network <name>
	// crawls within that network's scope and files its snapshots under
	// the name.
	Networks map[string]Network `json:"networks,omitempty" yaml:"networks,omitempty"`
	// Credentials are tried in order, per detected platform, on a
	// neighbour that is not in the inventory. Without an entry for its
	// platform nav does not log in to it and it stays a proposal.
	Credentials map[string][]Login `json:"credentials,omitempty" yaml:"credentials,omitempty"`
	// Ignore lists addresses and CIDRs discovery never contacts or
	// proposes.
	Ignore []string `json:"ignore,omitempty" yaml:"ignore,omitempty"`
}

// Network is one named network for discovery.
type Network struct {
	// Scope lists CIDRs crawl may contact. It is a hard boundary.
	Scope []string `json:"scope,omitempty" yaml:"scope,omitempty"`
	// Depth is how many neighbour hops crawl follows (default 3).
	Depth int `json:"depth,omitempty" yaml:"depth,omitempty"`
	// Ranges are swept for hosts before the crawl: CIDRs, dash ranges
	// (10.0.10.1-50), addresses, or "auto" for the local subnets.
	Ranges []string `json:"ranges,omitempty" yaml:"ranges,omitempty"`
	// Timing is the sweep profile: cautious, balanced (default) or
	// aggressive.
	Timing string `json:"timing,omitempty" yaml:"timing,omitempty"`
}

// Login is one way to log in to a discovered device: a credential
// reference, and optionally the user and transport (default: the
// inventory defaults). In YAML a bare string is a credential reference.
type Login struct {
	User        string `json:"user,omitempty" yaml:"user,omitempty"`
	Credentials string `json:"credentials,omitempty" yaml:"credentials,omitempty"`
	Transport   string `json:"transport,omitempty" yaml:"transport,omitempty"`
}

// UnmarshalYAML accepts a bare credential reference or a mapping.
func (l *Login) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		l.Credentials = n.Value
		return nil
	}
	type plain Login
	return n.Decode((*plain)(l))
}

// Load reads and validates an inventory file.
func Load(path string) (*Inventory, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read inventory: %w", err)
	}
	return Parse(b)
}

// Parse decodes and validates inventory YAML, then applies defaults.
func Parse(b []byte) (*Inventory, error) {
	var inv Inventory
	if err := yaml.Unmarshal(b, &inv); err != nil {
		return nil, fmt.Errorf("parse inventory: %w", err)
	}
	if err := inv.validate(); err != nil {
		return nil, err
	}
	inv.applyDefaults()
	if err := inv.validateTransports(); err != nil {
		return nil, err
	}
	return &inv, nil
}

func (inv *Inventory) validate() error {
	for _, ig := range inv.Discovery.Ignore {
		if _, err := ParseAddrOrPrefix(ig); err != nil {
			return fmt.Errorf("inventory: discovery.ignore: %w", err)
		}
	}
	for name, n := range inv.Discovery.Networks {
		for _, sc := range n.Scope {
			if _, err := ParseAddrOrPrefix(sc); err != nil {
				return fmt.Errorf("inventory: discovery.networks.%s.scope: %w", name, err)
			}
		}
		for _, r := range n.Ranges {
			if !validRange(r) {
				return fmt.Errorf("inventory: discovery.networks.%s.ranges: %q is not a CIDR, address, dash range or auto", name, r)
			}
		}
		switch n.Timing {
		case "", "cautious", "balanced", "aggressive":
		default:
			return fmt.Errorf("inventory: discovery.networks.%s.timing: %q (want cautious, balanced or aggressive)", name, n.Timing)
		}
	}
	for p, ls := range inv.Discovery.Credentials {
		for _, l := range ls {
			if l.Credentials == "" && l.User == "" {
				return fmt.Errorf("inventory: discovery.credentials.%s has an empty entry", p)
			}
		}
	}
	seen := map[string]bool{}
	for i, t := range inv.Targets {
		if t.Name == "" {
			return fmt.Errorf("inventory: target %d has no name", i)
		}
		if seen[t.Name] {
			return fmt.Errorf("inventory: duplicate target %q", t.Name)
		}
		seen[t.Name] = true
		if !t.Kind.Valid() {
			return fmt.Errorf("inventory: target %q has invalid kind %q", t.Name, t.Kind)
		}
	}
	return nil
}

// validateTransports checks settings that depend on defaults being applied.
func (inv *Inventory) validateTransports() error {
	for _, t := range inv.Targets {
		if t.Port < 0 || t.Port > 65535 {
			return fmt.Errorf("inventory: target %q has invalid port %d", t.Name, t.Port)
		}
		if (t.Transport == "ssh" || t.Transport == "api" || t.Transport == "snmp") && t.Address == "" {
			return fmt.Errorf("inventory: target %q uses %s but has no address", t.Name, t.Transport)
		}
	}
	return nil
}

func (inv *Inventory) applyDefaults() {
	for i := range inv.Targets {
		t := &inv.Targets[i]
		if t.Transport == "" && t.Platform == "snmp" {
			t.Transport = "snmp"
		}
		if t.Transport == "" {
			t.Transport = inv.Defaults.Transport
		}
		if t.Transport == "snmp" {
			// Default credentials are for SSH. Sent as an SNMP community
			// they would cross the network in clear text, so SNMP
			// targets name their own.
			continue
		}
		if t.User == "" {
			t.User = inv.Defaults.User
		}
		if t.Credentials == "" {
			t.Credentials = inv.Defaults.Credentials
		}
		if t.BecomeCredentials == "" {
			t.BecomeCredentials = inv.Defaults.BecomeCredentials
		}
	}
}

// Groups returns every group name used in the inventory, sorted.
func (inv *Inventory) Groups() []string {
	set := map[string]bool{}
	for _, t := range inv.Targets {
		for _, g := range t.Groups {
			set[g] = true
		}
	}
	out := make([]string, 0, len(set))
	for g := range set {
		out = append(out, g)
	}
	sort.Strings(out)
	return out
}

// validRange reports whether r looks like a sweep range. nav discover
// checks it fully when it sweeps.
func validRange(r string) bool {
	r = strings.TrimSpace(r)
	if kw, _, _ := strings.Cut(r, ":"); strings.EqualFold(kw, "auto") {
		return true
	}
	if lo, hi, ok := strings.Cut(r, "-"); ok {
		if _, err := netip.ParseAddr(strings.TrimSpace(lo)); err != nil {
			return false
		}
		hi = strings.TrimSpace(hi)
		if _, err := strconv.Atoi(hi); err == nil {
			return true
		}
		_, err := netip.ParseAddr(hi)
		return err == nil
	}
	_, err := ParseAddrOrPrefix(r)
	return err == nil
}

// ParseAddrOrPrefix reads a CIDR or a single address (as a /32 or /128).
func ParseAddrOrPrefix(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not an address or CIDR", s)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

package inventory

import (
	"fmt"
	"sort"
	"strings"
)

// StarterOptions fill in a starter inventory.
type StarterOptions struct {
	// Network names the discovery network the file sets up.
	Network string
	// Scope and Ranges are what nav discover swept.
	Scope  []string
	Ranges []string
	Timing string
	// Date is when, for the header.
	Date string
	// By names what wrote the file, for the header (default "nav
	// discover").
	By string
	// Access are the access profiles to write, in order. Without any,
	// the access section is the commented-out example.
	Access []NamedProfile
	// SweepRanges writes Ranges as the network's ranges, swept on every
	// nav discover, instead of commenting them out.
	SweepRanges bool
}

// NamedProfile is an access profile with its name, for writing.
type NamedProfile struct {
	Name    string
	Profile Profile
	// Comment is written above the profile.
	Comment string
}

// Starter returns a new inventory file with every option nav understands:
// the ones a discovery run decided are set, the rest are commented out
// with their defaults. Its targets list is empty; AppendTargets adds the
// proposals.
func Starter(o StarterOptions) []byte {
	net := o.Network
	if net == "" {
		net = "default"
	}
	timing := o.Timing
	if timing == "" {
		timing = "balanced"
	}
	list := func(ss []string) string {
		q := make([]string, len(ss))
		for i, s := range ss {
			q[i] = scalar(s)
		}
		return "[" + strings.Join(q, ", ") + "]"
	}
	scope := "  # scope: [10.0.0.0/24]          # hard boundary; default: the swept ranges and mapped subnets"
	if len(o.Scope) > 0 {
		scope = "      scope: " + list(o.Scope) + "   # hard boundary for crawl"
	} else {
		scope = "      " + strings.TrimPrefix(scope, "  ")
	}
	ranges := "      # ranges: [auto]               # swept on every nav discover"
	switch {
	case len(o.Ranges) > 0 && o.SweepRanges:
		ranges = "      ranges: " + list(o.Ranges) + "   # swept on every nav discover"
	case len(o.Ranges) > 0:
		ranges = "      # ranges: " + list(o.Ranges) + "   # uncomment to sweep on every nav discover"
	}
	by := o.By
	if by == "" {
		by = "nav discover"
	}
	var b strings.Builder
	fmt.Fprintf(&b, `# Navigator inventory, started by %s on %s.
# Every option nav understands is listed; the ones not in use are commented
# out with their default. Secrets are never written here, only references:
#   file:<key path>   SSH private key
#   agent             SSH agent only
#   keyring:<name>    OS keyring (nav keyring set <name>)
#   env:<VAR>         environment variable
#   password          prompt once per run
# An SSH target with no credentials uses the agent, then default key files.
#
# nav map has no settings here: it maps the selected targets with their
# modules. Its options are flags: --root, --hosts, --ascii, --network,
# --save, --rescan, --from <file|latest>, -o text|table|json|yaml|dot|
# mermaid|csv. nav discover's settings are the discovery section at the end.

defaults:
  transport: ssh                     # local, ssh, api, snmp, kubeconfig
  # timeout: 30s                     # per target, for the whole run
  # user: admin                      # SSH and API user (never applied to snmp targets)
  # credentials: agent               # never applied to snmp targets
  # become_credentials: password     # sudo: password, keyring:<name> or ssh
  # ssh:
  #   port: 22
  #   known_hosts: [~/.ssh/known_hosts]
  #   connect_timeout: 10s
  #   keepalive: 30s                 # negative turns keepalives off
  #   max_sessions: 8                # concurrent commands per connection

# Access profiles: set each device type's login once. For every value,
# highest first: the target's own field, profiles it names in access:,
# profiles matched by group or label, by platform, by kind, then defaults.
# nav inventory show <target> prints where each value came from. With
# discover: true nav discover may log in to new devices with the profile,
# and --write leaves out what the profile supplies. SNMP targets take
# logins only from profiles with transport: snmp.
%s
# Targets nav found. Check each one, set its user and
# credentials, then run nav check. Every target option, with defaults:
#
#   - name: <unique name>
#     kind: host                     # host, switch, cluster
#     platform: linux                # linux, routeros, snmp, kubernetes
#     address: 10.0.0.10
#     port: 22                       # 161 for snmp
#     transport: ssh                 # local, ssh, api (RouterOS REST), snmp, kubeconfig
#     user: admin
#     credentials: keyring:<name>    # over snmp: the v2c community or v3 auth password
#     become_credentials: password   # Linux sudo: password, keyring:<name> or ssh
#     access: [breakglass]           # access profiles by name, above the matched ones
#     timeout: 30s                   # whole run on this target; --timeout wins
#     kubeconfig: ~/.kube/config     # kubernetes only
#     context: prod
#     groups: [lab]
#     labels: {site: home, role: core}
#     vars:
#       # Linux
#       sudo: false                  # run root-only reads (firewall, ss -p, lldpctl) under sudo -n
#       load_warn_per_cpu: 2.0
#       mem_warn_pct: 10             # free memory
#       mem_fail_pct: 5
#       fs_warn_pct: 85              # filesystem used
#       fs_fail_pct: 95
#       net_require_default_route: true   # warn when there is no IPv4 default route
#       net_probe_gateway: true      # ping each default gateway twice
#       net_dns_probe: true          # send one DNS query to each resolver
#       net_dns_test_name: intranet.example.com   # a name that must resolve
#       net_min_speed_mbps: 1000     # warn on NICs linked slower; 0 off
#       net_expected_mtu: 9000       # warn when an interface with addresses differs; 0 off
#       net_counter_sample_s: 2      # seconds between two counter reads; 0 off
#       if_drop_warn_pct: 0          # drops per packet; 0 off (if_error_warn_pct below applies too)
#       net_expect_forwarding: false # unset: warn when forwarding is on and nothing explains it
#       net_ignore_interfaces: [eno2, "wl*"]   # left out of the network checks
#       # Time sync, on every platform (nav ntp)
#       ntp_check: true              # false: skip the NTP checks
#       ntp_offset_warn_ms: 100      # offset the NTP client reports
#       ntp_offset_fail_ms: 1000
#       ntp_max_stratum: 0           # warn above this stratum; 0 off
#       ntp_min_sources: 1           # warn with fewer reachable sources
#       ntp_servers: [10.0.0.1]      # servers the target must use; unset: not checked
#       ntp_skew_warn_ms: 500        # clock vs the other targets, beyond what nav can measure
#       ntp_skew_fail_ms: 2000
#       # RouterOS (transport api is the v7 REST API)
#       rest_scheme: https           # https or http
#       tls_fingerprint: <sha256 hex of the certificate>
#       tls_ca_file: ~/.config/navigator/site-ca.pem
#       tls_insecure: false
#       max_routes: 20000            # skip the route table above this many routes
#       cpu_warn_pct: 80
#       cpu_fail_pct: 95
#       storage_warn_pct: 10         # free
#       storage_fail_pct: 5
#       temp_warn_c: 70
#       temp_fail_c: 85
#       if_error_warn_pct: 0.1       # errors per packet
#       # SNMP (transport snmp)
#       snmp_version: 2c             # 1, 2c or 3
#       snmp_transport: udp          # udp or tcp
#       snmp_timeout: 5s             # per request
#       snmp_retries: 2
#       snmp_max_repetitions: 20     # GETBULK size, at most 100
#       snmp_max_rows: 50000         # per table column
#       snmp_user: nav-ro            # v3; default: the target's user
#       snmp_security_level: authPriv   # noAuthNoPriv, authNoPriv, authPriv
#       snmp_auth_protocol: sha      # md5, sha, sha224, sha256, sha384, sha512
#       snmp_priv_protocol: aes      # des, aes, aes192, aes256, aes192c, aes256c
#       snmp_priv_credentials: keyring:<name>
#       snmp_context: ""
targets:
# ------------------------------------------------------------ Discovery
# nav discover sweeps ranges (--range, or ranges below), maps the targets,
# follows LLDP/CDP/MNDP neighbours inside the scope, saves the map and
# proposes new targets (--write appends them to targets above). Flags:
# -t/-g/-l seeds, --range, --network, --scope, --depth, --root, --timing,
# --ports, --icmp, --snmp, --no-mndp, --no-identify, --write, --yes.
discovery:
  networks:
    %s:%s
%s
%s
      # timing: %s                   # cautious, balanced or aggressive
      # depth: 3                     # neighbour hops
  # Tried in order on a device that is not in targets, after the access
  # profiles with discover: true that match it. Without either nav never
  # logs in to it (or sends it SNMP); it is only proposed. A bare string is
  # a credential reference, access:<name> a profile; the rest comes from
  # matching profiles, then defaults above.
  # credentials:
  #   routeros: [access:routeros, keyring:mikrotik-ro, {user: nav-ro, credentials: "file:~/.ssh/id_ed25519"}]
  #   linux: [agent]
  #   snmp: [keyring:snmp-ro]        # v2c communities for the sweep's sysDescr probe and SNMP mapping
  # ignore:                          # never contacted or proposed
  #   - 10.0.0.250
  #   - 10.0.99.0/28

# nav diff and nav baseline leave out facts that change on their own
# (uptime, counters, usage) unless --all. These patterns leave out more:
# without a dot a pattern matches any segment of a fact key, with a dot
# the whole key.
# drift:
#   ignore:
#     - "routes"                     # every routes.* key
#     - "system.kernel"              # one exact key
`, by, o.Date, accessSection(o.Access), net, pad(net), scope, ranges, timing)
	return []byte(b.String())
}

func pad(net string) string {
	if n := 31 - len(net); n > 0 {
		return strings.Repeat(" ", n) + "# nav discover --network " + net
	}
	return " # nav discover --network " + net
}

// accessExample is the access section of a file with no profiles yet.
const accessExample = `# access:
#   linux:
#     match: {platform: linux}       # kind, platform, groups (any), labels (all)
#     user: admin
#     credentials: agent
#     become_credentials: password   # sudo: password, keyring:<name>, env:<VAR> or ssh
#     # discover: false
#     # port: 22
#     # timeout: 30s
#     # vars: {sudo: true}
#   routeros:
#     match: {platform: routeros}
#     transport: ssh                 # set = applies only to targets with this transport
#     user: admin
#     credentials: file:~/.ssh/id_ed25519
#     discover: true
#   snmp:
#     match: {platform: snmp}
#     transport: snmp
#     credentials: keyring:snmp-ro   # the v2c community, a reference
#     vars: {snmp_version: 2c}
#   breakglass:                      # no match: only for targets with access: [breakglass]
#     user: root
#     credentials: password
`

// accessSection writes the access profiles, or the commented-out example
// when there are none.
func accessSection(ps []NamedProfile) string {
	if len(ps) == 0 {
		return accessExample
	}
	var b strings.Builder
	b.WriteString("access:\n")
	for i, np := range ps {
		if i > 0 {
			b.WriteString("\n")
		}
		if np.Comment != "" {
			for _, c := range strings.Split(np.Comment, "\n") {
				b.WriteString("  # " + c + "\n")
			}
		}
		b.WriteString(RenderProfile(np.Name, np.Profile, "  "))
	}
	b.WriteString(`
  # Every profile option:
  #   <name>:
  #     match:                       # every condition set must hold; none = only by name
  #       kind: [host]               # host, switch, cluster
  #       platform: [linux]
  #       groups: [lab]              # any of these
  #       labels: {site: home}       # all of these
  #     discover: false              # true: nav discover may log in to NEW devices with it
  #     transport: ssh               # set = applies only to targets with this transport
  #     port: 22
  #     user: admin
  #     credentials: keyring:<name>  # a reference, never the secret
  #     become_credentials: password # sudo: password, keyring:<name>, env:<VAR> or ssh
  #     timeout: 30s                 # whole run per target; --timeout wins
  #     kubeconfig: ~/.kube/config
  #     context: prod
  #     vars: {}                     # module settings, merged under the target's vars
  # breakglass:                      # no match: only for targets with access: [breakglass]
  #   user: root
  #   credentials: password
`)
	return b.String()
}

// RenderProfile writes one access profile as YAML at indent: the values
// it sets, and every other profile option commented out with its
// default, so the file keeps listing them.
func RenderProfile(name string, p Profile, indent string) string {
	var b strings.Builder
	in := indent + "  "
	line := func(set bool, k, v, example, note string) {
		head := in + k + ": " + v
		if !set {
			head = in + "# " + k + ": " + example
		}
		if note != "" {
			head = alignComment(head, "# "+note, 37)
		}
		b.WriteString(head + "\n")
	}
	b.WriteString(indent + scalar(name) + ":\n")
	line(!p.Match.empty(), "match", MatchFlow(p.Match), "{platform: linux}", "kind, platform, groups (any), labels (all)")
	line(p.Discover, "discover", "true", "false", "true: nav discover may log in to new devices with it")
	line(p.Transport != "", "transport", p.Transport, "ssh", "set = applies only to targets with this transport")
	line(p.Port != 0, "port", fmt.Sprint(p.Port), "22", "")
	line(p.User != "", "user", scalar(p.User), "admin", "")
	line(p.Credentials != "", "credentials", scalar(p.Credentials), "keyring:<name>", "a reference, never the secret")
	line(p.BecomeCredentials != "", "become_credentials", scalar(p.BecomeCredentials), "password", "sudo: password, keyring:<name>, env:<VAR> or ssh")
	line(p.Timeout != 0, "timeout", p.Timeout.String(), "30s", "")
	if p.Kubeconfig != "" || p.Context != "" {
		line(p.Kubeconfig != "", "kubeconfig", scalar(p.Kubeconfig), "~/.kube/config", "")
		line(p.Context != "", "context", scalar(p.Context), "prod", "")
	}
	if len(p.Vars) == 0 {
		b.WriteString(in + "# vars: {}\n")
		return b.String()
	}
	b.WriteString(in + "vars:\n")
	keys := make([]string, 0, len(p.Vars))
	for k := range p.Vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.WriteString(in + "  " + k + ": " + VarText(p.Vars[k]) + "\n")
	}
	return b.String()
}

// VarText writes a vars value as YAML.
func VarText(v any) string {
	switch x := v.(type) {
	case string:
		// Digits read back as a number, which every vars reader takes
		// (snmp_version: 3).
		if x != "" && strings.Trim(x, "0123456789") == "" && len(x) < 10 {
			return x
		}
		return scalar(x)
	case nil:
		return "null"
	}
	return fmt.Sprint(v)
}

// MatchFlow writes a match as a YAML flow mapping.
func MatchFlow(m Match) string {
	var p []string
	if len(m.Kind) > 0 {
		p = append(p, "kind: "+flowOrOne(m.Kind))
	}
	if len(m.Platform) > 0 {
		p = append(p, "platform: "+flowOrOne(m.Platform))
	}
	if len(m.Groups) > 0 {
		p = append(p, "groups: "+FlowList(m.Groups))
	}
	if len(m.Labels) > 0 {
		keys := make([]string, 0, len(m.Labels))
		for k := range m.Labels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		kv := make([]string, len(keys))
		for i, k := range keys {
			kv[i] = scalar(k) + ": " + scalar(m.Labels[k])
		}
		p = append(p, "labels: {"+strings.Join(kv, ", ")+"}")
	}
	return "{" + strings.Join(p, ", ") + "}"
}

func flowOrOne(ss []string) string {
	if len(ss) == 1 {
		return scalar(ss[0])
	}
	return FlowList(ss)
}

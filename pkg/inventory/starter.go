package inventory

import (
	"fmt"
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
	if len(o.Ranges) > 0 {
		ranges = "      # ranges: " + list(o.Ranges) + "   # uncomment to sweep on every nav discover"
	}
	var b strings.Builder
	fmt.Fprintf(&b, `# Navigator inventory, started by nav discover on %s.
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
# access:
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

# Targets nav discover proposed. Check each one, set its user and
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
`, o.Date, net, pad(net), scope, ranges, timing)
	return []byte(b.String())
}

func pad(net string) string {
	if n := 31 - len(net); n > 0 {
		return strings.Repeat(" ", n) + "# nav discover --network " + net
	}
	return " # nav discover --network " + net
}

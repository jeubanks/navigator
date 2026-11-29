package inventory

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Profile is a named access profile: how nav reaches a class of targets.
// Profiles apply automatically to the targets their match selects, or by
// name from a target's access list. A target's own fields always win.
type Profile struct {
	// Match selects targets automatically. Every condition set must hold.
	// An empty match applies the profile only by name.
	Match Match `json:"match,omitzero" yaml:"match,omitempty"`
	// Discover lets nav discover try this profile on new devices it
	// matches. Without it nav discover never logs in with it.
	Discover bool `json:"discover,omitempty" yaml:"discover,omitempty"`

	// Transport also binds the profile: when set, the profile applies
	// only to targets whose transport is the same.
	Transport string `json:"transport,omitempty" yaml:"transport,omitempty"`
	Port      int    `json:"port,omitempty" yaml:"port,omitempty"`
	User      string `json:"user,omitempty" yaml:"user,omitempty"`
	// Credentials is a reference, never a secret. Over SNMP it is the
	// v2c community or the v3 auth password.
	Credentials       string        `json:"credentials,omitempty" yaml:"credentials,omitempty"`
	BecomeCredentials string        `json:"become_credentials,omitempty" yaml:"become_credentials,omitempty"`
	Timeout           time.Duration `json:"timeout,omitempty" yaml:"timeout,omitempty"`
	Kubeconfig        string        `json:"kubeconfig,omitempty" yaml:"kubeconfig,omitempty"`
	Context           string        `json:"context,omitempty" yaml:"context,omitempty"`
	// Vars are module settings (SNMP version and v3 settings, REST TLS
	// options, sudo...), merged key by key under the target's own.
	Vars map[string]any `json:"vars,omitempty" yaml:"vars,omitempty"`
}

// Match selects the targets a profile applies to.
type Match struct {
	Kind     StringList        `json:"kind,omitempty" yaml:"kind,omitempty"`
	Platform StringList        `json:"platform,omitempty" yaml:"platform,omitempty"`
	Groups   StringList        `json:"groups,omitempty" yaml:"groups,omitempty"` // any of them
	Labels   map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"` // all of them
}

// StringList is a list that YAML may also give as a single string.
type StringList []string

// UnmarshalYAML accepts a scalar or a sequence.
func (s *StringList) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		if n.Value != "" {
			*s = StringList{n.Value}
		}
		return nil
	}
	var l []string
	if err := n.Decode(&l); err != nil {
		return err
	}
	*s = l
	return nil
}

func (m Match) empty() bool {
	return len(m.Kind) == 0 && len(m.Platform) == 0 && len(m.Groups) == 0 && len(m.Labels) == 0
}

// Tiers, lowest first. A value from a higher tier wins.
const (
	tierDefaults = iota
	tierKind
	tierPlatform
	tierGroup
	tierNamed
	tierTarget
)

// tier is how specific the match is: by group or label beats by
// platform, which beats by kind.
func (m Match) tier() int {
	switch {
	case len(m.Groups) > 0 || len(m.Labels) > 0:
		return tierGroup
	case len(m.Platform) > 0:
		return tierPlatform
	}
	return tierKind
}

func (m Match) matches(t Target) bool {
	if m.empty() {
		return false
	}
	if len(m.Kind) > 0 && !slices.Contains(m.Kind, string(t.Kind)) {
		return false
	}
	if len(m.Platform) > 0 && !slices.Contains(m.Platform, t.Platform) {
		return false
	}
	if len(m.Groups) > 0 && !slices.ContainsFunc(m.Groups, t.InGroup) {
		return false
	}
	for k, v := range m.Labels {
		if t.Labels[k] != v {
			return false
		}
	}
	return true
}

// why says how the match selected t, for provenance.
func (m Match) why() string {
	var p []string
	if len(m.Groups) > 0 {
		p = append(p, "group "+strings.Join(m.Groups, "|"))
	}
	keys := slices.Sorted(maps.Keys(m.Labels))
	for _, k := range keys {
		p = append(p, k+"="+m.Labels[k])
	}
	if len(m.Platform) > 0 {
		p = append(p, "platform "+strings.Join(m.Platform, "|"))
	}
	if len(m.Kind) > 0 {
		p = append(p, "kind "+strings.Join(m.Kind, "|"))
	}
	return strings.Join(p, ", ")
}

// layer is one source of values for a target.
type layer struct {
	tier   int
	name   string // profile name; "" for defaults
	origin string
	p      Profile
}

// Origin values that are not a profile.
const (
	OriginTarget   = "target"
	OriginDefaults = "defaults"
	// OriginRemoteSSH: a remote address and no transport set anywhere.
	OriginRemoteSSH = "remote address (ssh)"
)

// remoteAddress reports whether addr names another machine: set, and not
// localhost, which the local transport reads.
func remoteAddress(addr string) bool {
	return addr != "" && addr != "localhost" && addr != "local"
}

// layers returns the profiles that apply to t, highest tier first, then
// by name. Named profiles come from t.Access.
func (inv *Inventory) layers(t Target) ([]layer, error) {
	var out []layer
	for _, n := range t.Access {
		p, ok := inv.Access[n]
		if !ok {
			return nil, fmt.Errorf("inventory: target %q: access profile %q is not defined under access", t.Name, n)
		}
		out = append(out, layer{tier: tierNamed, name: n, origin: "access " + n + " (target access)", p: p})
	}
	for _, n := range slices.Sorted(maps.Keys(inv.Access)) {
		p := inv.Access[n]
		if slices.Contains(t.Access, n) || !p.Match.matches(t) {
			continue
		}
		out = append(out, layer{tier: p.Match.tier(), name: n, origin: "access " + n + " (" + p.Match.why() + ")", p: p})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].tier > out[j].tier })
	return out, nil
}

// Resolve returns t as nav uses it: every field t leaves empty is filled
// from the access profiles that apply to it, then the defaults, and
// Origins says where each value came from. Precedence, highest first:
// the target, profiles it names in access, profiles matched by group or
// label, by platform, by kind, then defaults. Two profiles of the same
// rank that set a field differently are an error.
//
// SNMP targets take user, port and credentials only from the target and
// from profiles whose transport is snmp, never from defaults or other
// profiles: an SSH password must never go out as a community.
func (inv *Inventory) Resolve(t Target) (Target, error) {
	ls, err := inv.layers(t)
	if err != nil {
		return t, err
	}
	t.Vars = maps.Clone(t.Vars)
	t.Labels = maps.Clone(t.Labels)
	t.Access = slices.Clone(t.Access)
	org := map[string]string{}
	set := func(field string, have bool) {
		if have {
			org[field] = OriginTarget
		}
	}
	set("transport", t.Transport != "")
	set("port", t.Port != 0)
	set("user", t.User != "")
	set("credentials", t.Credentials != "")
	set("become_credentials", t.BecomeCredentials != "")
	set("timeout", t.Timeout != 0)
	set("kubeconfig", t.Kubeconfig != "")
	set("context", t.Context != "")
	for k := range t.Vars {
		org["vars."+k] = OriginTarget
	}

	// pick returns the value of the highest layer that sets it, with an
	// error when another layer of that tier sets something else.
	type val struct {
		v      any
		origin string
	}
	pick := func(field string, ls []layer, get func(Profile) (any, bool)) (val, bool, error) {
		var best *layer
		var bv any
		for i := range ls {
			l := &ls[i]
			v, ok := get(l.p)
			if !ok {
				continue
			}
			if best == nil {
				best, bv = l, v
				continue
			}
			if l.tier < best.tier {
				break
			}
			if fmt.Sprint(v) != fmt.Sprint(bv) {
				return val{}, false, fmt.Errorf("inventory: target %q: access profiles %q and %q both set %s (%v, %v); name one in the target's access or set %s on the target", t.Name, best.name, l.name, field, bv, v, field)
			}
		}
		if best == nil {
			return val{}, false, nil
		}
		return val{bv, best.origin}, true, nil
	}

	// Transport first: it decides which profiles apply.
	if t.Transport == "" {
		v, ok, err := pick("transport", ls, func(p Profile) (any, bool) { return p.Transport, p.Transport != "" })
		if err != nil && inv.Defaults.Transport != "" {
			// Profiles of one rank for several transports (routeros
			// over ssh and over api): the default transport picks
			// among them, and a target names another with transport.
			top := -1
			for _, l := range ls {
				if l.p.Transport == "" {
					continue
				}
				if top < 0 {
					top = l.tier
				}
				if l.tier == top && l.p.Transport == inv.Defaults.Transport {
					v, ok, err = val{l.p.Transport, l.origin}, true, nil
					break
				}
			}
		}
		switch {
		case err != nil:
			return t, err
		case ok:
			t.Transport, org["transport"] = v.v.(string), v.origin
		case t.Platform == "snmp":
			t.Transport, org["transport"] = "snmp", "platform snmp"
		case inv.Defaults.Transport != "":
			t.Transport, org["transport"] = inv.Defaults.Transport, OriginDefaults
		case remoteAddress(t.Address) && t.Kind != KindCluster && t.Platform != "kubernetes":
			// A remote host or switch with no transport anywhere: SSH is
			// what nav reaches Linux and RouterOS with, so use it rather
			// than fail at dial time.
			t.Transport, org["transport"] = "ssh", OriginRemoteSSH
		}
	}
	snmp := t.Transport == "snmp"
	var use []layer
	for _, l := range ls {
		if l.p.Transport == "" || l.p.Transport == t.Transport {
			use = append(use, l)
		}
	}
	// login fields over SNMP only from profiles made for SNMP.
	login := use
	if snmp {
		login = nil
		for _, l := range use {
			if l.p.Transport == "snmp" {
				login = append(login, l)
			}
		}
	}
	str := func(field string, dst *string, from []layer, get func(Profile) string, def string) error {
		if *dst != "" {
			return nil
		}
		v, ok, err := pick(field, from, func(p Profile) (any, bool) { s := get(p); return s, s != "" })
		if err != nil {
			return err
		}
		if ok {
			*dst, org[field] = v.v.(string), v.origin
		} else if def != "" {
			*dst, org[field] = def, OriginDefaults
		}
		return nil
	}
	d := inv.Defaults
	if snmp {
		d = Defaults{}
	}
	if err := str("user", &t.User, login, func(p Profile) string { return p.User }, d.User); err != nil {
		return t, err
	}
	if err := str("credentials", &t.Credentials, login, func(p Profile) string { return p.Credentials }, d.Credentials); err != nil {
		return t, err
	}
	if err := str("become_credentials", &t.BecomeCredentials, login, func(p Profile) string { return p.BecomeCredentials }, d.BecomeCredentials); err != nil {
		return t, err
	}
	if err := str("kubeconfig", &t.Kubeconfig, use, func(p Profile) string { return p.Kubeconfig }, ""); err != nil {
		return t, err
	}
	if err := str("context", &t.Context, use, func(p Profile) string { return p.Context }, ""); err != nil {
		return t, err
	}
	if t.Port == 0 {
		v, ok, err := pick("port", login, func(p Profile) (any, bool) { return p.Port, p.Port != 0 })
		if err != nil {
			return t, err
		}
		if ok {
			t.Port, org["port"] = v.v.(int), v.origin
		}
	}
	if t.Timeout == 0 {
		v, ok, err := pick("timeout", use, func(p Profile) (any, bool) { return p.Timeout, p.Timeout != 0 })
		if err != nil {
			return t, err
		}
		if ok {
			t.Timeout, org["timeout"] = v.v.(time.Duration), v.origin
		}
	}
	keys := map[string]bool{}
	for _, l := range use {
		for k := range l.p.Vars {
			keys[k] = true
		}
	}
	for _, k := range slices.Sorted(maps.Keys(keys)) {
		if _, ok := t.Vars[k]; ok {
			continue
		}
		from := use
		if snmp && strings.HasSuffix(k, "_credentials") {
			from = login
		}
		v, ok, err := pick("vars."+k, from, func(p Profile) (any, bool) { v, ok := p.Vars[k]; return v, ok })
		if err != nil {
			return t, err
		}
		if ok {
			if t.Vars == nil {
				t.Vars = map[string]any{}
			}
			t.Vars[k], org["vars."+k] = v.v, v.origin
		}
	}
	t.Origins = org
	return t, nil
}

// Minimize drops the fields of t that the access profiles and defaults
// would supply anyway, so a written target does not repeat them. A
// profile in t.Access is dropped too when the profiles that match t
// without it give the same login.
func (inv *Inventory) Minimize(t Target) Target {
	want, err := inv.Resolve(t)
	if err != nil {
		return t
	}
	same := func(c Target) bool {
		r, err := inv.Resolve(c)
		if err != nil {
			return false
		}
		return r.Transport == want.Transport && r.Port == want.Port && r.User == want.User &&
			r.Credentials == want.Credentials && r.BecomeCredentials == want.BecomeCredentials
	}
	if len(t.Access) > 0 {
		c := t
		c.Access = nil
		if same(c) {
			t = c
		}
	}
	for _, f := range []func(*Target){
		func(c *Target) { c.Credentials = "" },
		func(c *Target) { c.User = "" },
		func(c *Target) { c.Port = 0 },
		func(c *Target) { c.Transport = "" },
		func(c *Target) { c.BecomeCredentials = "" },
	} {
		c := t
		f(&c)
		if same(c) {
			t = c
		}
	}
	return t
}

// DiscoverProfiles returns the names of the profiles with discover: true
// that match t, most specific first.
func (inv *Inventory) DiscoverProfiles(t Target) []string {
	ls, err := inv.layers(Target{Name: t.Name, Kind: t.Kind, Platform: t.Platform, Groups: t.Groups, Labels: t.Labels})
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range ls {
		if l.p.Discover {
			out = append(out, l.name)
		}
	}
	return out
}

// SNMPDiscoverRefs returns the v1/v2c communities of the discover: true
// profiles made for SNMP, for the sweep's sysDescr probe, with the
// profile each came from.
func (inv *Inventory) SNMPDiscoverRefs() (refs, names []string) {
	for _, n := range slices.Sorted(maps.Keys(inv.Access)) {
		p := inv.Access[n]
		if !p.Discover || p.Transport != "snmp" || p.Credentials == "" {
			continue
		}
		if v := fmt.Sprint(p.Vars["snmp_version"]); p.Vars["snmp_version"] != nil && v != "1" && v != "2c" && v != "2" {
			continue
		}
		refs, names = append(refs, p.Credentials), append(names, n)
	}
	return refs, names
}

// validRef reports whether s is a credential reference, so a secret
// pasted into the file is caught before it is ever used.
func validRef(s string, become bool) bool {
	switch s {
	case "", "agent", "password":
		return true
	case "ssh":
		return become
	}
	scheme, arg, ok := strings.Cut(s, ":")
	if !ok || arg == "" {
		return false
	}
	switch scheme {
	case "keyring", "env", "file":
		return true
	}
	return false
}

func (inv *Inventory) validateAccess() error {
	for _, n := range slices.Sorted(maps.Keys(inv.Access)) {
		p := inv.Access[n]
		where := "inventory: access." + n
		if n == "" || strings.ContainsAny(n, " ,:") {
			return fmt.Errorf("%s: a profile name has no spaces, commas or colons", where)
		}
		if !validRef(p.Credentials, false) {
			return fmt.Errorf("%s: credentials must be a reference (agent, password, file:<path>, keyring:<name> or env:<VAR>), never the secret itself", where)
		}
		if !validRef(p.BecomeCredentials, true) || strings.HasPrefix(p.BecomeCredentials, "file:") || p.BecomeCredentials == "agent" {
			return fmt.Errorf("%s: become_credentials must be password, ssh, keyring:<name> or env:<VAR>", where)
		}
		for k, v := range p.Vars {
			if s, ok := v.(string); ok && strings.HasSuffix(k, "_credentials") && !validRef(s, false) {
				return fmt.Errorf("%s: vars.%s must be a reference (keyring:<name>, env:<VAR> or password), never the secret itself", where, k)
			}
		}
		if p.Port < 0 || p.Port > 65535 {
			return fmt.Errorf("%s: invalid port %d", where, p.Port)
		}
		for _, k := range p.Match.Kind {
			if !Kind(k).Valid() {
				return fmt.Errorf("%s: match.kind %q (want host, switch or cluster)", where, k)
			}
		}
		if p.Discover && p.Match.empty() {
			return fmt.Errorf("%s: discover: true needs a match (nav discover tries it on new devices the match selects)", where)
		}
	}
	return nil
}

// ProfilesFor returns the names of the access profiles that apply to t,
// highest precedence first. A profile that applies may still have every
// value overridden.
func (inv *Inventory) ProfilesFor(t Target) []string {
	ls, err := inv.layers(t)
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range ls {
		if l.p.Transport == "" || l.p.Transport == t.Transport {
			out = append(out, l.name)
		}
	}
	return out
}

// String describes a match for listings ("by name only" when empty).
func (m Match) String() string {
	if m.empty() {
		return "by name only"
	}
	return m.why()
}

// Equal reports whether two matches select the same targets.
func (m Match) Equal(o Match) bool {
	return slices.Equal(m.Kind, o.Kind) && slices.Equal(m.Platform, o.Platform) &&
		slices.Equal(m.Groups, o.Groups) && maps.Equal(m.Labels, o.Labels)
}

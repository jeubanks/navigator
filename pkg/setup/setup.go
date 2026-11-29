// Package setup holds what nav init knows without a terminal: the answers
// a wizard run collects (and an answers file replays), how a device
// type's answers become an access profile, and how a site's inventory
// file is written or changed from them. The questions themselves come
// from the modules (module.SetupProvider).
package setup

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
)

// Answers is everything a nav init run decided. Written by --save-answers
// and replayed by --answers; it never holds a secret, only references.
// In update mode (nav init --edit) only what is set is changed.
type Answers struct {
	Project       string `json:"project" yaml:"project"`
	Description   string `json:"description,omitempty" yaml:"description,omitempty"`
	Dir           string `json:"dir,omitempty" yaml:"dir,omitempty"`
	SharedKeyring bool   `json:"shared_keyring,omitempty" yaml:"shared_keyring,omitempty"`
	Site          string `json:"site" yaml:"site"`
	SiteNote      string `json:"site_description,omitempty" yaml:"site_description,omitempty"`
	// Use makes the project and site current (default true).
	Use *bool `json:"use,omitempty" yaml:"use,omitempty"`

	// Network is the discovery network the ranges belong to (default
	// "default", the one nav discover uses without --network).
	Network string   `json:"network,omitempty" yaml:"network,omitempty"`
	Ranges  []string `json:"ranges,omitempty" yaml:"ranges,omitempty"`
	Timing  string   `json:"timing,omitempty" yaml:"timing,omitempty"`
	// Sweep runs the sweep now (default true when there are ranges).
	Sweep *bool `json:"sweep,omitempty" yaml:"sweep,omitempty"`

	// Devices are the ticked device types by type, with their answers.
	Devices map[string]Device `json:"devices,omitempty" yaml:"devices,omitempty"`
	// Keep says which swept devices become targets.
	Keep Keep `json:"keep,omitzero" yaml:"keep,omitempty"`
	// Targets are added by hand.
	Targets []TargetAnswer `json:"targets,omitempty" yaml:"targets,omitempty"`
	// TrustHostKeys trusts the SSH host keys of the new targets without
	// asking. Off, a replay leaves them for nav known-hosts add.
	TrustHostKeys bool `json:"trust_host_keys,omitempty" yaml:"trust_host_keys,omitempty"`
	// Collect runs the first collect and check (default true).
	Collect *bool `json:"collect,omitempty" yaml:"collect,omitempty"`
	// Baseline names the baseline saved after the first run (default
	// "day0"; "-" saves none).
	Baseline string `json:"baseline,omitempty" yaml:"baseline,omitempty"`

	// Update mode only.
	RemoveDevices []string `json:"remove_devices,omitempty" yaml:"remove_devices,omitempty"`
	RemoveTargets []string `json:"remove_targets,omitempty" yaml:"remove_targets,omitempty"`
}

// Device is one ticked device type: its profile name and its answers,
// keyed by question field (user, credentials, vars.sudo, discover...).
type Device struct {
	Profile string            `json:"profile,omitempty" yaml:"profile,omitempty"`
	Values  map[string]string `json:",inline" yaml:",inline"`
}

// TargetAnswer is a target added by hand.
type TargetAnswer struct {
	Name    string `json:"name" yaml:"name"`
	Address string `json:"address" yaml:"address"`
	// Type is the device type (linux, routeros, snmp).
	Type string `json:"type" yaml:"type"`
	Port int    `json:"port,omitempty" yaml:"port,omitempty"`
}

// Keep modes.
const (
	KeepSupported = "supported" // devices a ticked type claims (default)
	KeepAll       = "all"       // same as supported: nav cannot read the rest
	KeepNone      = "none"
)

// Keep is a keep mode, or the addresses and names to keep. In YAML it is
// a string or a list.
type Keep struct {
	Mode  string   `json:"mode,omitempty" yaml:"mode,omitempty"`
	Hosts []string `json:"hosts,omitempty" yaml:"hosts,omitempty"`
}

// IsZero is for omitempty.
func (k Keep) IsZero() bool { return k.Mode == "" && len(k.Hosts) == 0 }

// UnmarshalYAML accepts a mode or a list of addresses and names.
func (k *Keep) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		switch n.Value {
		case KeepSupported, KeepAll, KeepNone, "":
			k.Mode = n.Value
			return nil
		}
		return fmt.Errorf("keep: %q (want supported, all, none or a list of addresses)", n.Value)
	}
	return n.Decode(&k.Hosts)
}

// MarshalYAML writes the mode or the list.
func (k Keep) MarshalYAML() (any, error) {
	if len(k.Hosts) > 0 {
		return k.Hosts, nil
	}
	return k.Mode, nil
}

// Wants reports whether a found device (by address or name) is kept.
func (k Keep) Wants(addr, name string) bool {
	if len(k.Hosts) > 0 {
		return slices.Contains(k.Hosts, addr) || name != "" && slices.Contains(k.Hosts, name)
	}
	return k.Mode != KeepNone
}

// Load reads an answers file.
func Load(path string) (*Answers, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var a Answers
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&a); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &a, nil
}

// Save writes a to path with a header that says how to replay it.
func (a *Answers) Save(path string) error {
	b, err := yaml.Marshal(a)
	if err != nil {
		return err
	}
	head := "# nav init answers, " + time.Now().Format("2006-01-02") + ". Replay with nav init --answers " + path + "\n" +
		"# (nav init --edit --answers to apply them to an existing site). Secrets are\n" +
		"# references only (keyring:<name>, env:<VAR>, password, file:<key>).\n"
	return os.WriteFile(path, append([]byte(head), b...), 0o600)
}

// Bool returns *p, or def when unset.
func Bool(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

// Ptr returns a pointer to v.
func Ptr[T any](v T) *T { return &v }

// Value returns a question's default answer, with $USER expanded.
func Value(q module.Question) string {
	if q.Default == "$USER" {
		if u, err := user.Current(); err == nil {
			name := u.Username
			// Windows: DOMAIN\user.
			if i := strings.LastIndexByte(name, '\\'); i >= 0 {
				name = name[i+1:]
			}
			return name
		}
		return ""
	}
	return q.Default
}

// DiscoverField is the answer that sets the profile's discover flag; the
// wizard asks it for every device type.
const DiscoverField = "discover"

// BuildProfile turns a device type's answers into its access profile.
// Questions that do not apply (When) are left out, so an answer left
// over from another choice never reaches the file.
func BuildProfile(spec module.SetupSpec, values map[string]string) (inventory.Profile, error) {
	p := inventory.Profile{Match: spec.Match, Transport: spec.Transport}
	for _, q := range Applicable(spec, values) {
		v, ok := values[q.Field]
		if !ok || v == "" {
			continue
		}
		if err := setField(&p, q.Field, v, q.Type); err != nil {
			return p, fmt.Errorf("%s: %s: %w", spec.Type, q.Field, err)
		}
	}
	if v := values[DiscoverField]; v != "" {
		if err := setField(&p, DiscoverField, v, "bool"); err != nil {
			return p, fmt.Errorf("%s: %w", spec.Type, err)
		}
	}
	return p, nil
}

// Applicable returns the questions of spec that are asked given values.
func Applicable(spec module.SetupSpec, values map[string]string) []module.Question {
	var out []module.Question
	for _, q := range spec.Questions {
		if q.Applies(values) {
			out = append(out, q)
		}
	}
	return out
}

// Fields are the profile fields a device type manages: its questions'
// and discover. Update mode changes only these, so anything else set in
// the file by hand stays.
func Fields(spec module.SetupSpec) []string {
	var out []string
	for _, q := range spec.Questions {
		if !slices.Contains(out, q.Field) {
			out = append(out, q.Field)
		}
	}
	return append(out, DiscoverField)
}

// ProfileValues reads a profile back as answers, for update mode.
func ProfileValues(spec module.SetupSpec, p inventory.Profile) map[string]string {
	out := map[string]string{}
	for _, f := range Fields(spec) {
		if v, ok := getField(p, f); ok {
			out[f] = v
		}
	}
	return out
}

func setField(p *inventory.Profile, field, v, typ string) error {
	if k, ok := strings.CutPrefix(field, "vars."); ok {
		var val any = v
		switch typ {
		case "bool":
			b, err := strconv.ParseBool(v)
			if err != nil {
				return fmt.Errorf("%q is not true or false", v)
			}
			val = b
		case "int":
			n, err := strconv.Atoi(v)
			if err != nil {
				return fmt.Errorf("%q is not a number", v)
			}
			val = n
		}
		if p.Vars == nil {
			p.Vars = map[string]any{}
		}
		p.Vars[k] = val
		return nil
	}
	switch field {
	case "transport":
		p.Transport = v
	case "user":
		p.User = v
	case "credentials":
		p.Credentials = v
	case "become_credentials":
		p.BecomeCredentials = v
	case "kubeconfig":
		p.Kubeconfig = v
	case "context":
		p.Context = v
	case "port":
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("%q is not a port", v)
		}
		p.Port = n
	case "timeout":
		d, err := time.ParseDuration(v)
		if err != nil {
			return err
		}
		p.Timeout = d
	case DiscoverField:
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("%q is not true or false", v)
		}
		p.Discover = b
	default:
		return fmt.Errorf("unknown profile field %q", field)
	}
	return nil
}

func getField(p inventory.Profile, field string) (string, bool) {
	if k, ok := strings.CutPrefix(field, "vars."); ok {
		v, ok := p.Vars[k]
		if !ok {
			return "", false
		}
		return fmt.Sprint(v), true
	}
	s := ""
	switch field {
	case "transport":
		s = p.Transport
	case "user":
		s = p.User
	case "credentials":
		s = p.Credentials
	case "become_credentials":
		s = p.BecomeCredentials
	case "kubeconfig":
		s = p.Kubeconfig
	case "context":
		s = p.Context
	case "port":
		if p.Port != 0 {
			s = strconv.Itoa(p.Port)
		}
	case "timeout":
		if p.Timeout != 0 {
			s = p.Timeout.String()
		}
	case DiscoverField:
		return strconv.FormatBool(p.Discover), true
	}
	return s, s != ""
}

// fieldText is a profile field's value as YAML, for update mode.
func fieldText(p inventory.Profile, field string) (string, bool) {
	if k, ok := strings.CutPrefix(field, "vars."); ok {
		v, ok := p.Vars[k]
		if !ok {
			return "", false
		}
		return inventory.VarText(v), true
	}
	if field == DiscoverField {
		return strconv.FormatBool(p.Discover), p.Discover
	}
	v, ok := getField(p, field)
	if field == "port" || field == "timeout" {
		return v, ok
	}
	return inventory.Scalar(v), ok
}

// TypeFor returns the device type that claims a found device's platform:
// the first ticked type, in wizard order, that lists it.
func TypeFor(specs []module.SetupSpec, platform string) (module.SetupSpec, bool) {
	for _, s := range specs {
		if platform != "" && slices.Contains(s.Platforms, platform) {
			return s, true
		}
	}
	return module.SetupSpec{}, false
}

// Spec finds a device type by id.
func Spec(specs []module.SetupSpec, typ string) (module.SetupSpec, bool) {
	for _, s := range specs {
		if s.Type == typ {
			return s, true
		}
	}
	return module.SetupSpec{}, false
}

// ProfileName is the access profile a device type writes.
func (d Device) ProfileName(typ string) string {
	if d.Profile != "" {
		return d.Profile
	}
	return typ
}

// NewTarget is a target of device type spec. platform is the found
// device's platform ("" for one added by hand).
func NewTarget(spec module.SetupSpec, name, addr, platform string, port int) inventory.Target {
	if platform == "" && len(spec.Platforms) > 0 {
		platform = spec.Platforms[0]
	}
	if port == 22 {
		port = 0 // the default
	}
	t := inventory.Target{Name: name, Kind: spec.Kind, Platform: platform, Address: addr, Port: port}
	if spec.TargetTransport != "" && (spec.TargetTransport != "snmp" || platform != "snmp") {
		t.Transport = spec.TargetTransport
	}
	if t.Transport == "snmp" {
		t.Port = 0 // the sweep's SSH port is not the SNMP port
	}
	return t
}

// ErrNoDevices is returned when no device type is ticked.
var ErrNoDevices = errors.New("no device types chosen")

package module

import (
	"cmp"
	"slices"

	"github.com/jeubanks/navigator/pkg/inventory"
)

// SetupProvider is implemented by modules that nav init offers as a
// device type. The wizard lists every registered provider, so a new
// module shows up in nav init by implementing it: nothing in the wizard
// names a module.
type SetupProvider interface {
	Setup() SetupSpec
}

// SetupSpec describes one device type for nav init: which targets it
// covers, the access profile it writes and the questions that fill it.
type SetupSpec struct {
	// Type is the device type's id, used in answers files and as the
	// default access profile name ("linux", "routeros", "snmp").
	Type        string `json:"type" yaml:"type"`
	Title       string `json:"title" yaml:"title"`
	Description string `json:"description" yaml:"description"`
	// Order sorts device types in the wizard, lowest first. Types that
	// read a vendor directly come before protocol types such as SNMP,
	// and claim a found device first.
	Order int `json:"order" yaml:"order"`
	// Kind is the kind of the targets the type adds.
	Kind inventory.Kind `json:"kind" yaml:"kind"`
	// Platforms are the sweep platforms (discovery.Host.Platform) the
	// type claims: a found device of one of them becomes a target of
	// this type. The first is the platform a target added by hand gets.
	Platforms []string `json:"platforms" yaml:"platforms"`
	// Match and Transport are the access profile's match and transport.
	Match     inventory.Match `json:"match" yaml:"match"`
	Transport string          `json:"transport,omitempty" yaml:"transport,omitempty"`
	// TargetTransport, when set, is written on every target of this type
	// (an SNMP target whose platform is routeros needs transport: snmp).
	TargetTransport string `json:"target_transport,omitempty" yaml:"target_transport,omitempty"`
	// Questions fill the profile, in order.
	Questions []Question `json:"questions" yaml:"questions"`
}

// QuestionKind is how the wizard asks a question.
type QuestionKind string

// Question kinds.
const (
	// AskInput is a line of text.
	AskInput QuestionKind = "input"
	// AskSelect picks one of Options.
	AskSelect QuestionKind = "select"
	// AskConfirm is yes or no; the value is "true" or "false".
	AskConfirm QuestionKind = "confirm"
	// AskCredential picks how a secret is supplied (one of Methods) and
	// yields a reference such as keyring:<name>, never the secret. For
	// keyring the wizard offers to store the secret right away.
	AskCredential QuestionKind = "credential"
)

// Credential methods for AskCredential.
const (
	CredNone     = "none"     // not set
	CredAgent    = "agent"    // SSH agent only
	CredFile     = "file"     // SSH private key file
	CredKeyring  = "keyring"  // OS keyring, stored now or later
	CredPassword = "password" // prompt on every run
	CredEnv      = "env"      // environment variable
	CredSSH      = "ssh"      // sudo: the SSH login password
)

// Question is one value of the access profile.
type Question struct {
	// Field is the profile field the answer sets: transport, port, user,
	// credentials, become_credentials, timeout, kubeconfig, context,
	// discover, or vars.<key>. It also names the answer in answers files.
	Field string       `json:"field" yaml:"field"`
	Kind  QuestionKind `json:"kind" yaml:"kind"`
	Title string       `json:"title" yaml:"title"`
	Help  string       `json:"help,omitempty" yaml:"help,omitempty"`
	// Default is the answer offered first. "$USER" is the local user.
	Default string `json:"default,omitempty" yaml:"default,omitempty"`
	// Options are the choices of AskSelect.
	Options []Choice `json:"options,omitempty" yaml:"options,omitempty"`
	// Methods are the choices of AskCredential, the default first.
	Methods []string `json:"methods,omitempty" yaml:"methods,omitempty"`
	// Keyring is the default keyring:<name> name (without the project)
	// for AskCredential.
	Keyring string `json:"keyring,omitempty" yaml:"keyring,omitempty"`
	// Type is the vars value type: string (default), bool or int.
	Type string `json:"type,omitempty" yaml:"type,omitempty"`
	// When asks the question only if every listed field's answer is one
	// of the values.
	When map[string][]string `json:"when,omitempty" yaml:"when,omitempty"`
	// Optional lets an AskInput answer be empty (the field is left out).
	Optional bool `json:"optional,omitempty" yaml:"optional,omitempty"`
}

// Choice is one option of a select question.
type Choice struct {
	Value string `json:"value" yaml:"value"`
	Label string `json:"label" yaml:"label"`
}

// Applies reports whether q is asked, given the answers so far.
func (q Question) Applies(answers map[string]string) bool {
	for field, vals := range q.When {
		ok := false
		for _, v := range vals {
			if answers[field] == v {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// SetupSpecs returns the device types of every registered module that
// offers one, by Order then Type.
func (r *Registry) SetupSpecs() []SetupSpec {
	var out []SetupSpec
	for _, m := range r.All() {
		if p, ok := m.(SetupProvider); ok {
			out = append(out, p.Setup())
		}
	}
	slices.SortStableFunc(out, func(a, b SetupSpec) int {
		return cmp.Or(cmp.Compare(a.Order, b.Order), cmp.Compare(a.Type, b.Type))
	})
	return out
}

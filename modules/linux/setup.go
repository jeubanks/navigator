package linux

import (
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
)

// Setup implements module.SetupProvider: Linux hosts in nav init.
func (*Module) Setup() module.SetupSpec {
	return module.SetupSpec{
		Type:        "linux",
		Title:       "Linux hosts",
		Description: "servers and VMs over SSH: system, storage, services, network",
		Order:       10,
		Kind:        inventory.KindHost,
		Platforms:   []string{"linux"},
		Match:       inventory.Match{Platform: inventory.StringList{"linux"}},
		Questions: []module.Question{
			{Field: "user", Kind: module.AskInput, Title: "SSH user on the Linux hosts", Default: "$USER"},
			{
				Field: "credentials", Kind: module.AskCredential, Title: "How does nav log in to them?",
				Methods: []string{module.CredFile, module.CredAgent, module.CredKeyring, module.CredPassword, module.CredEnv},
				Default: "file:~/.ssh/id_ed25519", Keyring: "linux",
			},
			{
				Field: "become_credentials", Kind: module.AskCredential, Title: "Where does the sudo password come from?",
				Help:    "nav runs a few root-only reads (firewall, ss -p, lldpctl) under sudo. None: no sudo, or passwordless sudo.",
				Methods: []string{module.CredNone, module.CredPassword, module.CredKeyring, module.CredSSH, module.CredEnv},
				Keyring: "linux-sudo",
			},
			{
				Field: "vars.sudo", Kind: module.AskConfirm, Type: "bool", Title: "Is sudo passwordless there (run root-only reads with sudo -n)?",
				Default: "false", When: map[string][]string{"become_credentials": {""}},
			},
		},
	}
}

package mikrotik

import (
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
)

// Setup implements module.SetupProvider: MikroTik RouterOS in nav init.
func (*Module) Setup() module.SetupSpec {
	return module.SetupSpec{
		Type:        "routeros",
		Title:       "MikroTik RouterOS",
		Description: "MikroTik switches and routers over SSH or the v7 REST API",
		Order:       20,
		Kind:        inventory.KindSwitch,
		Platforms:   []string{"routeros"},
		Match:       inventory.Match{Platform: inventory.StringList{"routeros"}},
		Questions: []module.Question{
			{
				Field: "transport", Kind: module.AskSelect, Title: "How does nav talk to RouterOS?", Default: "ssh",
				Options: []module.Choice{{Value: "ssh", Label: "SSH (works everywhere)"}, {Value: "api", Label: "REST API (RouterOS v7, needs www-ssl or www)"}},
			},
			{Field: "user", Kind: module.AskInput, Title: "RouterOS user", Default: "admin"},
			{
				Field: "credentials", Kind: module.AskCredential, Title: "How does nav log in?",
				Help:    "RouterOS refuses SSH passwords for a user that has SSH keys.",
				Methods: []string{module.CredFile, module.CredAgent, module.CredKeyring, module.CredPassword, module.CredEnv},
				Default: "file:~/.ssh/id_ed25519", Keyring: "routeros",
			},
			{
				Field: "vars.rest_scheme", Kind: module.AskSelect, Title: "REST over", Default: "https",
				Options: []module.Choice{{Value: "https", Label: "HTTPS (www-ssl)"}, {Value: "http", Label: "plain HTTP (www): the password crosses the network in clear"}},
				When:    map[string][]string{"transport": {"api"}},
			},
			{
				Field: "vars.tls_insecure", Kind: module.AskConfirm, Type: "bool", Default: "false",
				Title: "Skip TLS certificate checks (self-signed certificates)?",
				Help:  "Safer: leave this off and set vars.tls_fingerprint or vars.tls_ca_file per target.",
				When:  map[string][]string{"transport": {"api"}, "vars.rest_scheme": {"https"}},
			},
		},
	}
}

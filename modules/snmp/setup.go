package snmp

import (
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
)

// Setup implements module.SetupProvider: any switch over SNMP in nav init.
func (*Module) Setup() module.SetupSpec {
	v3 := map[string][]string{"vars.snmp_version": {"3"}}
	return module.SetupSpec{
		Type:        "snmp",
		Title:       "Switches over SNMP",
		Description: "any vendor's switch or router, read-only through standard MIBs",
		Order:       90,
		Kind:        inventory.KindSwitch,
		// A RouterOS device found by the sweep is read over SNMP when
		// the MikroTik type is not ticked.
		Platforms:       []string{"snmp", "routeros"},
		Match:           inventory.Match{Kind: inventory.StringList{"switch"}},
		Transport:       "snmp",
		TargetTransport: "snmp",
		Questions: []module.Question{
			{
				Field: "vars.snmp_version", Kind: module.AskSelect, Title: "SNMP version", Default: "2c",
				Options: []module.Choice{{Value: "2c", Label: "v2c (community)"}, {Value: "3", Label: "v3 (user, auth and privacy)"}, {Value: "1", Label: "v1"}},
			},
			{
				Field: "credentials", Kind: module.AskCredential, Title: "Where does the read-only community come from?",
				Help:    "Stored as a reference; SNMP never borrows the SSH passwords.",
				Methods: []string{module.CredKeyring, module.CredEnv, module.CredPassword},
				Keyring: "snmp-community", When: map[string][]string{"vars.snmp_version": {"2c", "1"}},
			},
			{Field: "vars.snmp_user", Kind: module.AskInput, Title: "SNMPv3 user", Default: "nav-ro", When: v3},
			{
				Field: "vars.snmp_security_level", Kind: module.AskSelect, Title: "SNMPv3 security level", Default: "authPriv", When: v3,
				Options: []module.Choice{{Value: "authPriv", Label: "authPriv (auth and encryption)"}, {Value: "authNoPriv", Label: "authNoPriv"}, {Value: "noAuthNoPriv", Label: "noAuthNoPriv"}},
			},
			{
				Field: "vars.snmp_auth_protocol", Kind: module.AskSelect, Title: "SNMPv3 auth protocol", Default: "sha",
				Options: choices("md5", "sha", "sha224", "sha256", "sha384", "sha512"),
				When:    map[string][]string{"vars.snmp_version": {"3"}, "vars.snmp_security_level": {"authPriv", "authNoPriv"}},
			},
			{
				Field: "credentials", Kind: module.AskCredential, Title: "Where does the SNMPv3 auth password come from?",
				Methods: []string{module.CredKeyring, module.CredEnv, module.CredPassword}, Keyring: "snmp-auth",
				When: map[string][]string{"vars.snmp_version": {"3"}, "vars.snmp_security_level": {"authPriv", "authNoPriv"}},
			},
			{
				Field: "vars.snmp_priv_protocol", Kind: module.AskSelect, Title: "SNMPv3 privacy protocol", Default: "aes",
				Options: choices("des", "aes", "aes192", "aes256", "aes192c", "aes256c"),
				When:    map[string][]string{"vars.snmp_version": {"3"}, "vars.snmp_security_level": {"authPriv"}},
			},
			{
				Field: "vars.snmp_priv_credentials", Kind: module.AskCredential, Title: "Where does the SNMPv3 privacy password come from?",
				Methods: []string{module.CredKeyring, module.CredEnv, module.CredPassword}, Keyring: "snmp-priv",
				When: map[string][]string{"vars.snmp_version": {"3"}, "vars.snmp_security_level": {"authPriv"}},
			},
		},
	}
}

func choices(vs ...string) []module.Choice {
	out := make([]module.Choice, len(vs))
	for i, v := range vs {
		out[i] = module.Choice{Value: v, Label: v}
	}
	return out
}

package snmp

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jeubanks/navigator/pkg/inventory"
)

// Target vars the SNMP transport reads. Secrets are references only:
//
//	credentials             v1/v2c community, or the v3 auth password
//	vars.snmp_version       1, 2c (default) or 3
//	vars.snmp_user          v3 user (default: the target's user)
//	vars.snmp_security_level noAuthNoPriv, authNoPriv or authPriv
//	                        (default: from which protocols are set)
//	vars.snmp_auth_protocol md5, sha (default), sha224, sha256, sha384, sha512
//	vars.snmp_priv_protocol des, aes, aes192, aes256, aes192c, aes256c
//	vars.snmp_priv_credentials v3 privacy password reference
//	vars.snmp_context       v3 context name
//	vars.snmp_transport     udp (default) or tcp
//	vars.snmp_timeout       per request, seconds or a duration (default 5s)
//	vars.snmp_retries       default 2
//	vars.snmp_max_repetitions GETBULK size (default 20)
const (
	VarVersion         = "snmp_version"
	VarUser            = "snmp_user"
	VarSecurityLevel   = "snmp_security_level"
	VarAuthProtocol    = "snmp_auth_protocol"
	VarPrivProtocol    = "snmp_priv_protocol"
	VarPrivCredentials = "snmp_priv_credentials"
	VarContext         = "snmp_context"
	VarTransport       = "snmp_transport"
	VarTimeout         = "snmp_timeout"
	VarRetries         = "snmp_retries"
	VarMaxRepetitions  = "snmp_max_repetitions"
)

// Resolver turns a credential reference into a secret; label says what it
// is for. transport.Secrets.Resolve is one.
type Resolver func(ref, label string) (string, error)

// Secret is one credential reference a target needs, with its label.
type Secret struct {
	Ref, Label string
}

// Secrets lists the credential references t needs, so a caller can
// resolve (and prompt for) them before a concurrent run.
func Secrets(t inventory.Target) ([]Secret, error) {
	c, privRef, err := settings(t)
	if err != nil {
		return nil, err
	}
	switch {
	case c.Version != V3:
		return []Secret{{t.Credentials, "SNMP community for " + t.Name}}, nil
	case c.Level == NoAuthNoPriv:
		return nil, nil
	case c.Level == AuthNoPriv:
		return []Secret{{t.Credentials, "SNMPv3 auth password for " + c.User + "@" + t.Name}}, nil
	default:
		return []Secret{
			{t.Credentials, "SNMPv3 auth password for " + c.User + "@" + t.Name},
			{privRef, "SNMPv3 privacy password for " + c.User + "@" + t.Name},
		}, nil
	}
}

// ConfigFrom builds the Config for t, resolving its secrets with resolve.
func ConfigFrom(t inventory.Target, resolve Resolver) (Config, error) {
	c, _, err := settings(t)
	if err != nil {
		return c, err
	}
	refs, err := Secrets(t)
	if err != nil {
		return c, err
	}
	vals := make([]string, len(refs))
	for i, r := range refs {
		if vals[i], err = resolve(r.Ref, r.Label); err != nil {
			return c, err
		}
	}
	switch {
	case c.Version != V3:
		c.Community = vals[0]
	case c.Level == AuthNoPriv:
		c.AuthPassword = vals[0]
	case c.Level == AuthPriv:
		c.AuthPassword, c.PrivPassword = vals[0], vals[1]
	}
	return c, c.Validate()
}

// settings reads everything but the secrets.
func settings(t inventory.Target) (Config, string, error) {
	c := Config{Address: t.Address, Port: t.Port, Version: V2c}
	if v := varString(t, VarVersion); v != "" {
		switch strings.ToLower(strings.TrimPrefix(strings.ToLower(v), "v")) {
		case "1":
			c.Version = V1
		case "2", "2c":
			c.Version = V2c
		case "3":
			c.Version = V3
		default:
			return c, "", fmt.Errorf("vars.%s %q: want 1, 2c or 3", VarVersion, v)
		}
	}
	c.Network = strings.ToLower(varString(t, VarTransport))
	d, err := varDuration(t, VarTimeout)
	if err != nil {
		return c, "", err
	}
	c.Timeout = d
	c.Retries = varInt(t, VarRetries)
	if n := varInt(t, VarMaxRepetitions); n > 0 {
		c.MaxRepetitions = uint32(min(n, 100)) //nolint:gosec // bounded
	}
	if c.Version != V3 {
		if t.Credentials == "" {
			return c, "", fmt.Errorf("%s: no SNMP community; set credentials: keyring:<name> (nav keyring set <name>), env:<VAR> or password", t.Name)
		}
		return c, "", nil
	}
	c.User = varString(t, VarUser)
	if c.User == "" {
		c.User = t.User
	}
	c.Context = varString(t, VarContext)
	c.AuthProtocol = strings.ToLower(varString(t, VarAuthProtocol))
	c.PrivProtocol = strings.ToLower(varString(t, VarPrivProtocol))
	if c.PrivProtocol == "none" {
		c.PrivProtocol = ""
	}
	privRef := varString(t, VarPrivCredentials)
	switch lvl := strings.ToLower(varString(t, VarSecurityLevel)); lvl {
	case "noauthnopriv":
		c.Level = NoAuthNoPriv
	case "authnopriv":
		c.Level = AuthNoPriv
	case "authpriv":
		c.Level = AuthPriv
	case "":
		switch {
		case c.PrivProtocol != "" || privRef != "":
			c.Level = AuthPriv
		case t.Credentials != "" || c.AuthProtocol != "":
			c.Level = AuthNoPriv
		default:
			c.Level = NoAuthNoPriv
		}
	default:
		return c, "", fmt.Errorf("vars.%s %q: want noAuthNoPriv, authNoPriv or authPriv", VarSecurityLevel, lvl)
	}
	if c.Level != NoAuthNoPriv {
		if c.AuthProtocol == "" {
			c.AuthProtocol = "sha"
		}
		if t.Credentials == "" {
			return c, "", fmt.Errorf("%s: SNMPv3 %s needs the auth password: set credentials: keyring:<name>, env:<VAR> or password", t.Name, c.Level)
		}
	}
	if c.Level == AuthPriv {
		if c.PrivProtocol == "" {
			c.PrivProtocol = "aes"
		}
		if privRef == "" {
			return c, "", fmt.Errorf("%s: SNMPv3 authPriv needs the privacy password: set vars.%s: keyring:<name>, env:<VAR> or password", t.Name, VarPrivCredentials)
		}
	}
	return c, privRef, nil
}

func varString(t inventory.Target, k string) string {
	switch v := t.Vars[k].(type) {
	case string:
		return strings.TrimSpace(v)
	case int:
		return strconv.Itoa(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

func varInt(t inventory.Target, k string) int {
	switch v := t.Vars[k].(type) {
	case int:
		return v
	case float64:
		return int(v)
	case string:
		n, _ := strconv.Atoi(v)
		return n
	}
	return 0
}

func varDuration(t inventory.Target, k string) (time.Duration, error) {
	switch v := t.Vars[k].(type) {
	case nil:
		return 0, nil
	case int:
		return time.Duration(v) * time.Second, nil
	case float64:
		return time.Duration(v * float64(time.Second)), nil
	case string:
		if n, err := strconv.ParseFloat(v, 64); err == nil {
			return time.Duration(n * float64(time.Second)), nil
		}
		d, err := time.ParseDuration(v)
		if err != nil {
			return 0, fmt.Errorf("vars.%s %q: want seconds or a duration like 5s", k, v)
		}
		return d, nil
	}
	return 0, fmt.Errorf("vars.%s: want seconds or a duration like 5s", k)
}

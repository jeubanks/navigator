package transport

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
)

// Secrets resolves credential references to secrets for transports that
// are not SSH (SNMP, HTTP APIs):
//
//   - keyring:<name> reads the OS keyring (nav keyring set <name>)
//   - env:<VAR> reads an environment variable
//   - password asks the user through Prompt
//
// Every result is held in memory for the life of the Secrets, so a run
// asks once per reference. The zero value and a nil *Secrets read the OS
// keyring and the environment, and cannot prompt. Secrets is safe for
// concurrent use.
type Secrets struct {
	// Prompt asks the user for the secret described by label, with echo
	// off. Nil means there is no one to ask, and "password" fails.
	Prompt func(label string) (string, error)
	// Keyring reads the secret stored under name. Default: the OS keyring.
	Keyring func(name string) (string, error)

	mu    sync.Mutex
	cache map[string]string
}

// ErrNoPrompt is wrapped when a reference needs a prompt and there is no
// terminal to ask on.
var ErrNoPrompt = errors.New("no terminal to prompt on")

// Resolve returns the secret ref names. label says what the secret is for
// ("SNMP community for switch1"); it is shown in prompts and errors, and
// it keeps prompts for different targets apart.
func (s *Secrets) Resolve(ref, label string) (string, error) {
	if s == nil {
		s = &Secrets{}
	}
	scheme, arg, _ := strings.Cut(ref, ":")
	key := ref
	if ref == "password" {
		key = ref + "\x00" + label
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.cache[key]; ok {
		return v, nil
	}
	var v string
	var err error
	switch {
	case scheme == "keyring" && arg != "":
		get := s.Keyring
		if get == nil {
			get = KeyringGet
		}
		v, err = get(arg)
	case scheme == "env" && arg != "":
		var ok bool
		if v, ok = os.LookupEnv(arg); !ok || v == "" {
			err = fmt.Errorf("credentials env:%s: variable is not set", arg)
		}
	case ref == "password":
		if s.Prompt == nil {
			return "", fmt.Errorf("%s: credentials \"password\": %w; store it with nav keyring set <name> and use keyring:<name>", label, ErrNoPrompt)
		}
		v, err = s.Prompt(label)
	case ref == "":
		return "", fmt.Errorf("%s: no credentials set; use keyring:<name> (nav keyring set <name>), env:<VAR> or password", label)
	default:
		return "", fmt.Errorf("%s: credentials %q: %w (use keyring:<name>, env:<VAR> or password)", label, ref, ErrUnsupported)
	}
	if err != nil {
		return "", fmt.Errorf("%s: %w", label, err)
	}
	if v == "" {
		return "", fmt.Errorf("%s: %s is empty", label, ref)
	}
	if s.cache == nil {
		s.cache = map[string]string{}
	}
	s.cache[key] = v
	return v, nil
}

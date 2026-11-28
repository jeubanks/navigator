package transport

import (
	"errors"
	"fmt"

	"github.com/zalando/go-keyring"
)

// KeyringService is the OS keyring service name under which Navigator
// stores passwords. Each password's account is the name used in a
// "keyring:<name>" credentials reference.
const KeyringService = "navigator"

// ErrNoSecret is returned when the keyring holds no password for a name.
var ErrNoSecret = errors.New("no password stored")

// KeyringGet reads the password stored under name in the OS keyring.
func KeyringGet(name string) (string, error) {
	pw, err := keyring.Get(KeyringService, name)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", fmt.Errorf("%w for %q in the OS keyring; store one with: nav keyring set %s", ErrNoSecret, name, name)
	}
	if err != nil {
		return "", fmt.Errorf("read OS keyring: %w", err)
	}
	return pw, nil
}

// KeyringSet stores pw under name in the OS keyring.
func KeyringSet(name, pw string) error {
	if err := keyring.Set(KeyringService, name, pw); err != nil {
		return fmt.Errorf("write OS keyring: %w", err)
	}
	return nil
}

// KeyringDelete removes the password stored under name.
func KeyringDelete(name string) error {
	err := keyring.Delete(KeyringService, name)
	if errors.Is(err, keyring.ErrNotFound) {
		return fmt.Errorf("%w for %q in the OS keyring", ErrNoSecret, name)
	}
	if err != nil {
		return fmt.Errorf("write OS keyring: %w", err)
	}
	return nil
}

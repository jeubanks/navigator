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

// keyringService is the service in use: KeyringService, or a project's own
// "navigator/<project>" so projects never read each other's passwords.
var keyringService = KeyringService

// UseKeyringService makes keyring:<name> references, nav keyring set and
// nav keyring delete use service (empty restores KeyringService). nav sets
// it once per run from the selected project.
func UseKeyringService(service string) {
	if service == "" {
		service = KeyringService
	}
	keyringService = service
}

// CurrentKeyringService is the service keyring:<name> reads.
func CurrentKeyringService() string { return keyringService }

// ErrNoSecret is returned when the keyring holds no password for a name.
var ErrNoSecret = errors.New("no password stored")

// KeyringGet reads the password stored under name in the OS keyring.
func KeyringGet(name string) (string, error) {
	pw, err := keyring.Get(keyringService, name)
	if errors.Is(err, keyring.ErrNotFound) {
		where := "the OS keyring"
		if keyringService != KeyringService {
			where = fmt.Sprintf("the OS keyring (service %s, this project's own)", keyringService)
		}
		return "", fmt.Errorf("%w for %q in %s; store one with: nav keyring set %s", ErrNoSecret, name, where, name)
	}
	if err != nil {
		return "", fmt.Errorf("read OS keyring: %w", err)
	}
	return pw, nil
}

// KeyringSet stores pw under name in the OS keyring.
func KeyringSet(name, pw string) error {
	if err := keyring.Set(keyringService, name, pw); err != nil {
		return fmt.Errorf("write OS keyring: %w", err)
	}
	return nil
}

// KeyringDelete removes the password stored under name.
func KeyringDelete(name string) error {
	err := keyring.Delete(keyringService, name)
	if errors.Is(err, keyring.ErrNotFound) {
		return fmt.Errorf("%w for %q in the OS keyring", ErrNoSecret, name)
	}
	if err != nil {
		return fmt.Errorf("write OS keyring: %w", err)
	}
	return nil
}

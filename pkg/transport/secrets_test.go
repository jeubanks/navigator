package transport

import (
	"errors"
	"strings"
	"testing"
)

func TestSecretsResolve(t *testing.T) {
	prompts, reads := 0, 0
	s := &Secrets{
		Prompt:  func(label string) (string, error) { prompts++; return "typed-" + label, nil },
		Keyring: func(name string) (string, error) { reads++; return "kr-" + name, nil },
	}
	for range 2 {
		if v, err := s.Resolve("keyring:sw", "SNMP community for sw"); err != nil || v != "kr-sw" {
			t.Fatalf("keyring = %q %v", v, err)
		}
		if v, _ := s.Resolve("password", "a"); v != "typed-a" {
			t.Fatalf("prompt a = %q", v)
		}
		if v, _ := s.Resolve("password", "b"); v != "typed-b" {
			t.Fatalf("prompt b = %q", v)
		}
	}
	if reads != 1 || prompts != 2 {
		t.Errorf("keyring reads %d prompts %d, want 1 and 2", reads, prompts)
	}
	t.Setenv("NAV_TEST_SECRET", "from-env")
	if v, err := s.Resolve("env:NAV_TEST_SECRET", "x"); err != nil || v != "from-env" {
		t.Errorf("env = %q %v", v, err)
	}
	for _, ref := range []string{"", "file:/tmp/key", "env:NAV_TEST_UNSET_VAR", "keyring:"} {
		if _, err := s.Resolve(ref, "x"); err == nil {
			t.Errorf("Resolve(%q) succeeded", ref)
		}
	}
	var none *Secrets
	if _, err := none.Resolve("password", "x"); !errors.Is(err, ErrNoPrompt) {
		t.Errorf("nil Secrets prompt: %v", err)
	}
	bad := &Secrets{Keyring: func(string) (string, error) { return "", errors.New("locked") }}
	if _, err := bad.Resolve("keyring:sw", "SNMP community for sw"); err == nil || !strings.Contains(err.Error(), "SNMP community for sw") {
		t.Errorf("keyring error = %v", err)
	}
}

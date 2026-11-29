package cli

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestGoreleaserConfig keeps the release config parseable and wired to the
// collector: embedded builds, the signing key and the pack.
func TestGoreleaserConfig(t *testing.T) {
	b, err := os.ReadFile("../../.goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"-tags=embedcollector", "PackPublicKey={{.Env.NAV_COLLECTOR_PUBLIC_KEY}}", "-sign-key env:NAV_COLLECTOR_SIGNING_KEY", "dist/nav-collectors_*.tar.gz"} {
		if !strings.Contains(string(b), want) {
			t.Errorf(".goreleaser.yaml lacks %q", want)
		}
	}
}

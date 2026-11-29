package cli

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestGoreleaserConfig keeps the release config parseable and wired to the
// collector builds it embeds.
func TestGoreleaserConfig(t *testing.T) {
	b, err := os.ReadFile("../../.goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"-tags=embedcollector", "go run ./pkg/collector/builds/gen.go"} {
		if !strings.Contains(string(b), want) {
			t.Errorf(".goreleaser.yaml lacks %q", want)
		}
	}
}

// Package version holds build metadata, set with -ldflags at build time.
package version

// Set by the build: -X github.com/jeubanks/navigator/internal/version.Version=...
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// Info is build metadata in structured form.
type Info struct {
	Version string `json:"version" yaml:"version"`
	Commit  string `json:"commit" yaml:"commit"`
	Date    string `json:"date" yaml:"date"`
}

// Get returns the current build info.
func Get() Info { return Info{Version: Version, Commit: Commit, Date: Date} }

// Package builds holds the nav-collector builds embedded in release builds
// of nav (build tag embedcollector), with a manifest of their hashes.
// Without the tag, nav has none and looks in a local directory instead.
package builds

import "io/fs"

// Manifest describes the embedded builds.
type Manifest struct {
	Version string          `json:"version"`
	Commit  string          `json:"commit"`
	Files   map[string]File `json:"files"` // by GOARCH: amd64, arm64 (ppc64le in packs)
}

// File is one gzipped build; SHA256 and Size are of the uncompressed binary.
type File struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Embedded returns the manifest and the files, or ok false when this nav
// was built without collectors.
func Embedded() (m Manifest, files fs.FS, ok bool) { return embedded() }

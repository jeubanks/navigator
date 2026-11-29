//go:build embedcollector

package builds

import (
	"embed"
	"encoding/json"
	"io/fs"
)

//go:embed files
var files embed.FS

func embedded() (Manifest, fs.FS, bool) {
	sub, err := fs.Sub(files, "files")
	if err != nil {
		return Manifest{}, nil, false
	}
	b, err := fs.ReadFile(sub, "manifest.json")
	if err != nil {
		return Manifest{}, nil, false
	}
	var m Manifest
	if json.Unmarshal(b, &m) != nil {
		return Manifest{}, nil, false
	}
	return m, sub, true
}

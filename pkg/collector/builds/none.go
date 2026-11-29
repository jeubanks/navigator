//go:build !embedcollector

package builds

import "io/fs"

func embedded() (Manifest, fs.FS, bool) { return Manifest{}, nil, false }

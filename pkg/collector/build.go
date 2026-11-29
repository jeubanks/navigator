// Package collector pushes nav-collector to a Linux target over an exec
// transport, runs it once and reads its response. Nothing is installed:
// the binary lives in a private temporary directory for one run and
// deletes itself as it starts. See docs/remote-collector.md.
package collector

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/jeubanks/navigator/pkg/collector/builds"
)

// Build is one collector binary ready to send.
type Build struct {
	GOARCH  string
	Gzipped []byte // what goes over the wire
	Size    int64  // of the binary
	SHA256  string // of the binary, hex
	Version string // as built; "" when unknown
	Source  string // "embedded" or the local file
}

// ErrNoBuild is returned when nav has no collector for a platform.
var ErrNoBuild = errors.New("no nav-collector build")

// Lookup finds the build for goarch: in dir (or $NAV_COLLECTOR_DIR) when
// set, as nav-collector-linux-<arch> or the same with .gz; else the builds
// embedded in nav, checked against their manifest.
func Lookup(goarch, dir string) (*Build, error) {
	if dir == "" {
		dir = os.Getenv("NAV_COLLECTOR_DIR")
	}
	if dir != "" {
		return fromDir(goarch, dir)
	}
	m, files, ok := builds.Embedded()
	if !ok {
		return nil, fmt.Errorf("%w: this nav was built without collectors (make build embeds them, or set NAV_COLLECTOR_DIR)", ErrNoBuild)
	}
	f, ok := m.Files[goarch]
	if !ok {
		return nil, fmt.Errorf("%w for linux/%s: this nav embeds %s", ErrNoBuild, goarch, strings.Join(archs(m), ", "))
	}
	gz, err := fs.ReadFile(files, f.Name)
	if err != nil {
		return nil, err
	}
	if err := checkBuild(gz, f); err != nil {
		return nil, fmt.Errorf("embedded %s does not match its manifest: %w", f.Name, err)
	}
	return &Build{GOARCH: goarch, Gzipped: gz, Size: f.Size, SHA256: f.SHA256, Version: m.Version, Source: "embedded"}, nil
}

// checkBuild compares a gzipped build with its manifest entry.
func checkBuild(gz []byte, f builds.File) error {
	raw, err := gunzip(gz)
	if err != nil {
		return err
	}
	if int64(len(raw)) != f.Size || sha256hex(raw) != f.SHA256 {
		return errors.New("wrong size or SHA-256")
	}
	return nil
}

func archs(m builds.Manifest) []string {
	var out []string
	for a := range m.Files {
		out = append(out, a)
	}
	return out
}

func fromDir(goarch, dir string) (*Build, error) {
	base := filepath.Join(dir, "nav-collector-linux-"+goarch)
	var raw []byte
	var src string
	if b, err := os.ReadFile(base); err == nil {
		raw, src = b, base
	} else if gz, gerr := os.ReadFile(base + ".gz"); gerr == nil {
		if raw, err = gunzip(gz); err != nil {
			return nil, fmt.Errorf("%s.gz: %w", base, err)
		}
		src = base + ".gz"
	} else {
		return nil, fmt.Errorf("%w for linux/%s in %s", ErrNoBuild, goarch, dir)
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	return &Build{GOARCH: goarch, Gzipped: buf.Bytes(), Size: int64(len(raw)), SHA256: sha256hex(raw), Source: src}, nil
}

func gunzip(b []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(zr, 64<<20))
}

func sha256hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

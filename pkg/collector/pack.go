package collector

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jeubanks/navigator/pkg/collector/builds"
)

// A collector pack carries nav-collector builds for every Linux platform,
// for targets whose build is not embedded in nav and for sites with no
// internet. It is a tar.gz of manifest.json, manifest.json.sig (an
// Ed25519 signature of manifest.json, base64) and the gzipped builds the
// manifest lists. nav verifies the signature with the public key compiled
// into it, then every file's SHA-256, before using anything: offline, with
// no certificate authority or transparency log.

// PackPublicKey is the release signing key's public half, base64. Release
// builds set it with -ldflags -X; empty means this nav trusts no pack.
var PackPublicKey = ""

// Pack file names.
const (
	PackManifest  = "manifest.json"
	PackSignature = "manifest.json.sig"
)

// PackName is the release file name of the pack for a version.
func PackName(version string) string { return "nav-collectors_" + version + ".tar.gz" }

// DefaultPackURL is where nav collector fetch looks for a version's pack.
const DefaultPackURL = "https://github.com/jeubanks/navigator/releases/download/v{version}/nav-collectors_{version}.tar.gz"

// Errors from pack verification.
var (
	ErrNoKey       = errors.New("collector pack: this nav has no pack signing key (a development build?)")
	ErrBadSig      = errors.New("collector pack: signature does not verify")
	ErrPackContent = errors.New("collector pack: contents do not match the signed manifest")
)

// PublicKey decodes PackPublicKey.
func PublicKey() (ed25519.PublicKey, error) {
	if PackPublicKey == "" {
		return nil, ErrNoKey
	}
	b, err := base64.StdEncoding.DecodeString(PackPublicKey)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("collector pack: bad compiled-in public key")
	}
	return b, nil
}

// ParsePrivateKey reads a base64 Ed25519 seed (32 bytes) or private key
// (64 bytes).
func ParsePrivateKey(s string) (ed25519.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	switch len(b) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(b), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(b), nil
	}
	return nil, fmt.Errorf("signing key: %d bytes, want a 32-byte seed", len(b))
}

// WritePack writes a signed pack of the gzipped builds in files (name ->
// bytes) described by m.
func WritePack(w io.Writer, m builds.Manifest, files map[string][]byte, key ed25519.PrivateKey) error {
	mj, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(key, mj))
	zw := gzip.NewWriter(w)
	tw := tar.NewWriter(zw)
	add := func(name string, b []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(b)), ModTime: time.Unix(0, 0)}); err != nil {
			return err
		}
		_, err := tw.Write(b)
		return err
	}
	if err := add(PackManifest, mj); err != nil {
		return err
	}
	if err := add(PackSignature, []byte(sig+"\n")); err != nil {
		return err
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := add(n, files[n]); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return zw.Close()
}

// Pack is a verified pack.
type Pack struct {
	Manifest builds.Manifest
	// Raw and Sig are the manifest bytes as signed and their signature.
	Raw, Sig []byte
	// Files are the gzipped builds by name.
	Files map[string][]byte
}

// ReadPack reads and verifies a pack: the signature with pub, then each
// listed build's size and SHA-256.
func ReadPack(r io.Reader, pub ed25519.PublicKey) (*Pack, error) {
	p, err := readPack(r, pub)
	if err != nil {
		return nil, err
	}
	return p, nil
}

func readPack(r io.Reader, pub ed25519.PublicKey) (*Pack, error) {
	var m builds.Manifest
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("collector pack: %w", err)
	}
	tr := tar.NewReader(zr)
	files := map[string][]byte{}
	var total int64
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("collector pack: %w", err)
		}
		if h.Typeflag != tar.TypeReg || strings.Contains(h.Name, "/") || strings.HasPrefix(h.Name, ".") {
			return nil, fmt.Errorf("%w: unexpected entry %q", ErrPackContent, h.Name)
		}
		b, err := io.ReadAll(io.LimitReader(tr, 64<<20))
		if err != nil {
			return nil, err
		}
		if total += int64(len(b)); total > 256<<20 {
			return nil, fmt.Errorf("%w: too large", ErrPackContent)
		}
		files[h.Name] = b
	}
	if err := Verify(files[PackManifest], files[PackSignature], pub); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(files[PackManifest], &m); err != nil {
		return nil, fmt.Errorf("collector pack: manifest: %w", err)
	}
	out := &Pack{Manifest: m, Raw: files[PackManifest], Sig: files[PackSignature], Files: map[string][]byte{}}
	for arch, f := range m.Files {
		gz, ok := files[f.Name]
		if !ok {
			return nil, fmt.Errorf("%w: %s (linux/%s) is missing", ErrPackContent, f.Name, arch)
		}
		if err := checkBuild(gz, f); err != nil {
			return nil, err
		}
		out.Files[f.Name] = gz
	}
	return out, nil
}

// Verify checks a manifest's detached signature.
func Verify(manifest, sig []byte, pub ed25519.PublicKey) error {
	if pub == nil {
		return ErrNoKey
	}
	if len(manifest) == 0 || len(sig) == 0 {
		return fmt.Errorf("%w: no manifest or no signature", ErrBadSig)
	}
	s, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || !ed25519.Verify(pub, manifest, s) {
		return ErrBadSig
	}
	return nil
}

func checkBuild(gz []byte, f builds.File) error {
	raw, err := gunzip(gz)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrPackContent, f.Name, err)
	}
	if int64(len(raw)) != f.Size || sha256hex(raw) != f.SHA256 {
		return fmt.Errorf("%w: %s has the wrong size or SHA-256", ErrPackContent, f.Name)
	}
	return nil
}

// CacheDir is where imported packs live:
// <user cache>/navigator/collectors, under which each version has its own
// directory holding the manifest, its signature and the builds.
func CacheDir() (string, error) {
	if d := os.Getenv("NAV_COLLECTOR_CACHE"); d != "" {
		return d, nil
	}
	d, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "navigator", "collectors"), nil
}

// Import verifies a pack and unpacks it into the cache, keeping the
// manifest and signature as signed so the cache can be verified again.
func Import(r io.Reader, cache string, pub ed25519.PublicKey) (builds.Manifest, error) {
	p, err := ReadPack(r, pub)
	if err != nil {
		return builds.Manifest{}, err
	}
	m := p.Manifest
	if m.Version == "" || strings.ContainsAny(m.Version, `/\`) || strings.HasPrefix(m.Version, ".") {
		return m, fmt.Errorf("%w: bad version %q", ErrPackContent, m.Version)
	}
	dir := filepath.Join(cache, m.Version)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return m, err
	}
	files := map[string][]byte{PackManifest: p.Raw, PackSignature: p.Sig}
	for n, b := range p.Files {
		files[n] = b
	}
	return m, WritePackFiles(dir, files)
}

// WritePackFiles writes files into dir, each 0600.
func WritePackFiles(dir string, files map[string][]byte) error {
	for n, b := range files {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// Cached reads and verifies a version's cached builds.
func Cached(cache, version string, pub ed25519.PublicKey) (builds.Manifest, map[string][]byte, error) {
	var m builds.Manifest
	dir := filepath.Join(cache, version)
	mj, err := os.ReadFile(filepath.Join(dir, PackManifest))
	if err != nil {
		return m, nil, err
	}
	sig, err := os.ReadFile(filepath.Join(dir, PackSignature))
	if err != nil {
		return m, nil, err
	}
	if err := Verify(mj, sig, pub); err != nil {
		return m, nil, err
	}
	if err := json.Unmarshal(mj, &m); err != nil {
		return m, nil, err
	}
	files := map[string][]byte{}
	for _, f := range m.Files {
		gz, err := os.ReadFile(filepath.Join(dir, f.Name))
		if err != nil {
			return m, nil, fmt.Errorf("%w: %s missing from the cache", ErrPackContent, f.Name)
		}
		if err := checkBuild(gz, f); err != nil {
			return m, nil, err
		}
		files[f.Name] = gz
	}
	return m, files, nil
}

// Fetch downloads a version's pack from url (with {version} replaced) and
// imports it into the cache.
func Fetch(ctx context.Context, url, version, cache string, pub ed25519.PublicKey) (builds.Manifest, error) {
	if url == "" {
		url = DefaultPackURL
	}
	url = strings.ReplaceAll(url, "{version}", strings.TrimPrefix(version, "v"))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return builds.Manifest{}, err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return builds.Manifest{}, fmt.Errorf("collector pack: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return builds.Manifest{}, fmt.Errorf("collector pack: GET %s: %s", url, res.Status)
	}
	return Import(io.LimitReader(res.Body, 256<<20), cache, pub)
}

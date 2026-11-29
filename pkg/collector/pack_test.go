package collector

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/jeubanks/navigator/pkg/collector/builds"
)

func testPack(t *testing.T, version string) ([]byte, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := builds.Manifest{Version: version, Files: map[string]builds.File{}}
	files := map[string][]byte{}
	for _, arch := range []string{"amd64", "ppc64le"} {
		raw := []byte("collector for " + arch)
		var gz bytes.Buffer
		zw := gzip.NewWriter(&gz)
		_, _ = zw.Write(raw)
		_ = zw.Close()
		name := "nav-collector-linux-" + arch + ".gz"
		m.Files[arch] = builds.File{Name: name, SHA256: sha256hex(raw), Size: int64(len(raw))}
		files[name] = gz.Bytes()
	}
	var buf bytes.Buffer
	if err := WritePack(&buf, m, files, priv); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), pub
}

// rewrite changes one entry of a pack.
func rewrite(t *testing.T, pack []byte, name string, change func([]byte) []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(pack))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	tw := tar.NewWriter(zw)
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		b := new(bytes.Buffer)
		_, _ = b.ReadFrom(tr)
		data := b.Bytes()
		if h.Name == name {
			data = change(data)
		}
		h.Size = int64(len(data))
		_ = tw.WriteHeader(h)
		_, _ = tw.Write(data)
	}
	_ = tw.Close()
	_ = zw.Close()
	return out.Bytes()
}

func TestPackRoundTripAndTampering(t *testing.T) {
	pack, pub := testPack(t, "1.2.3")
	p, err := ReadPack(bytes.NewReader(pack), pub)
	if err != nil || p.Manifest.Version != "1.2.3" || len(p.Files) != 2 {
		t.Fatalf("read = %+v, %v", p, err)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := ReadPack(bytes.NewReader(pack), other); !errors.Is(err, ErrBadSig) {
		t.Errorf("wrong key: %v", err)
	}
	evilManifest := rewrite(t, pack, PackManifest, func(b []byte) []byte { return bytes.Replace(b, []byte("1.2.3"), []byte("1.2.4"), 1) })
	if _, err := ReadPack(bytes.NewReader(evilManifest), pub); !errors.Is(err, ErrBadSig) {
		t.Errorf("edited manifest: %v", err)
	}
	evilBuild := rewrite(t, pack, "nav-collector-linux-ppc64le.gz", func([]byte) []byte {
		var gz bytes.Buffer
		zw := gzip.NewWriter(&gz)
		_, _ = zw.Write([]byte("something else entirely"))
		_ = zw.Close()
		return gz.Bytes()
	})
	if _, err := ReadPack(bytes.NewReader(evilBuild), pub); !errors.Is(err, ErrPackContent) {
		t.Errorf("swapped build: %v", err)
	}
	unsigned := rewrite(t, pack, PackSignature, func([]byte) []byte { return nil })
	if _, err := ReadPack(bytes.NewReader(unsigned), pub); !errors.Is(err, ErrBadSig) {
		t.Errorf("no signature: %v", err)
	}
	if _, err := ReadPack(bytes.NewReader(pack), nil); !errors.Is(err, ErrNoKey) {
		t.Errorf("no key: %v", err)
	}
}

func TestImportCacheAndLookup(t *testing.T) {
	pack, pub := testPack(t, "1.2.3")
	cache := t.TempDir()
	t.Setenv("NAV_COLLECTOR_CACHE", cache)
	t.Setenv("NAV_COLLECTOR_DIR", "")
	old := PackPublicKey
	PackPublicKey = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() { PackPublicKey = old })

	if _, err := Import(bytes.NewReader(pack), cache, pub); err != nil {
		t.Fatal(err)
	}
	b, err := Lookup("ppc64le", "", "1.2.3")
	if err != nil || b.Source != "cache" || b.Version != "1.2.3" {
		t.Fatalf("lookup = %+v, %v", b, err)
	}
	if _, err := Lookup("arm64", "", "1.2.3"); !errors.Is(err, ErrNoBuild) {
		t.Errorf("missing arch: %v", err)
	}
	// Tampering with the cache after import is caught on use.
	if err := os.WriteFile(filepath.Join(cache, "1.2.3", "nav-collector-linux-ppc64le.gz"), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Lookup("ppc64le", "", "1.2.3"); err == nil {
		t.Error("tampered cache accepted")
	}
}

func TestFetch(t *testing.T) {
	pack, pub := testPack(t, "2.0.0")
	var asked string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.Path
		if r.URL.Path != "/v2.0.0/nav-collectors_2.0.0.tar.gz" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(pack)
	}))
	defer srv.Close()
	cache := t.TempDir()
	m, err := Fetch(context.Background(), srv.URL+"/v{version}/nav-collectors_{version}.tar.gz", "v2.0.0", cache, pub)
	if err != nil || m.Version != "2.0.0" {
		t.Fatalf("fetch = %+v, %v (asked %s)", m, err, asked)
	}
	if _, _, err := Cached(cache, "2.0.0", pub); err != nil {
		t.Errorf("cached: %v", err)
	}
	if _, err := Fetch(context.Background(), srv.URL+"/nothing/{version}", "2.0.0", cache, pub); err == nil {
		t.Error("404 accepted")
	}
}

func TestParsePrivateKey(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	for _, s := range []string{base64.StdEncoding.EncodeToString(priv.Seed()), base64.StdEncoding.EncodeToString(priv)} {
		k, err := ParsePrivateKey(s + "\n")
		if err != nil || !k.Equal(priv) {
			t.Errorf("parse: %v", err)
		}
	}
	if _, err := ParsePrivateKey("c2hvcnQ="); err == nil {
		t.Error("short key accepted")
	}
}

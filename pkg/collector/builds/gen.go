//go:build ignore

// gen builds nav-collector, gzips each build and writes a manifest.
//
// make collectors runs it for the builds embedded in nav (linux amd64,
// arm64 and arm) into pkg/collector/builds/files:
//
//	go run ./pkg/collector/builds/gen.go -version v1.2.3 -commit abc1234
//
// For a release it also builds every Linux platform and writes the signed
// collector pack (see pkg/collector/pack.go):
//
//	go run ./pkg/collector/builds/gen.go -all -out dist/collectors \
//	    -pack dist/nav-collectors_1.2.3.tar.gz -sign-key env:NAV_COLLECTOR_SIGNING_KEY
//
// -keygen prints a new signing key pair and exits.
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/jeubanks/navigator/pkg/collector"
	"github.com/jeubanks/navigator/pkg/collector/builds"
)

// Embedded are the builds nav carries; All adds the ones only the pack has.
var (
	embedded = []string{"amd64", "arm64", "arm"}
	all      = []string{"amd64", "arm64", "arm", "386", "riscv64", "ppc64le", "s390x"}
)

// maxGzipped is the size budget for one gzipped build.
const maxGzipped = 2_500_000

func main() {
	version := flag.String("version", "dev", "version to stamp")
	commit := flag.String("commit", "none", "commit to stamp")
	out := flag.String("out", "pkg/collector/builds/files", "output directory")
	everyArch := flag.Bool("all", false, "build every Linux platform, not only the embedded ones")
	pack := flag.String("pack", "", "also write a signed collector pack to this file")
	signKey := flag.String("sign-key", "", "pack signing key: env:VAR or file:PATH holding a base64 Ed25519 seed")
	keygen := flag.Bool("keygen", false, "print a new signing key pair and exit")
	flag.Parse()

	if *keygen {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("private (keep secret; base64 seed): %s\npublic (PackPublicKey):             %s\n",
			base64.StdEncoding.EncodeToString(priv.Seed()), base64.StdEncoding.EncodeToString(pub))
		return
	}
	archs := embedded
	if *everyArch {
		archs = all
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		log.Fatal(err)
	}
	pkg := "github.com/jeubanks/navigator/internal/version"
	ldflags := "-s -w -X " + pkg + ".Version=" + *version + " -X " + pkg + ".Commit=" + *commit
	m := builds.Manifest{Version: *version, Commit: *commit, Files: map[string]builds.File{}}
	files := map[string][]byte{}
	tmp, err := os.MkdirTemp("", "nav-collector-build")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	for _, arch := range archs {
		bin := filepath.Join(tmp, "nav-collector-linux-"+arch)
		cmd := exec.Command("go", "build", "-trimpath", "-ldflags", ldflags, "-o", bin, "./cmd/nav-collector")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch, "GOARM=6", "GOAMD64=v1", "GO386=softfloat")
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			log.Fatalf("%s: %v", arch, err)
		}
		raw, err := os.ReadFile(bin)
		if err != nil {
			log.Fatal(err)
		}
		var gz bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&gz, gzip.BestCompression)
		if _, err := zw.Write(raw); err != nil {
			log.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			log.Fatal(err)
		}
		if gz.Len() > maxGzipped {
			log.Fatalf("%s: %d bytes gzipped, over the %d-byte budget (docs/remote-collector.md)", arch, gz.Len(), maxGzipped)
		}
		name := "nav-collector-linux-" + arch + ".gz"
		if err := os.WriteFile(filepath.Join(*out, name), gz.Bytes(), 0o644); err != nil {
			log.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		m.Files[arch] = builds.File{Name: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(raw))}
		files[name] = gz.Bytes()
		log.Printf("%s: %d bytes, %d gzipped", arch, len(raw), gz.Len())
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(filepath.Join(*out, "manifest.json"), append(b, '\n'), 0o644); err != nil {
		log.Fatal(err)
	}
	if *pack == "" {
		return
	}
	key, err := readKey(*signKey)
	if err != nil {
		log.Fatal(err)
	}
	f, err := os.Create(*pack)
	if err != nil {
		log.Fatal(err)
	}
	if err := collector.WritePack(f, m, files, key); err != nil {
		log.Fatal(err)
	}
	if err := f.Close(); err != nil {
		log.Fatal(err)
	}
	log.Printf("pack %s: %d builds, public key %s", *pack, len(files), base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)))
}

func readKey(ref string) (ed25519.PrivateKey, error) {
	var s string
	switch {
	case strings.HasPrefix(ref, "env:"):
		s = os.Getenv(strings.TrimPrefix(ref, "env:"))
		if s == "" {
			return nil, fmt.Errorf("%s is empty", strings.TrimPrefix(ref, "env:"))
		}
	case strings.HasPrefix(ref, "file:"):
		b, err := os.ReadFile(strings.TrimPrefix(ref, "file:"))
		if err != nil {
			return nil, err
		}
		s = string(b)
	default:
		return nil, fmt.Errorf("-sign-key %q: use env:VAR or file:PATH", ref)
	}
	return collector.ParsePrivateKey(s)
}

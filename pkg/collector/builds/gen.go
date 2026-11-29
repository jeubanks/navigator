//go:build ignore

// gen builds nav-collector, gzips each build and writes a manifest.
//
// make collectors (and goreleaser) runs it for the builds embedded in nav,
// linux amd64 and arm64, into pkg/collector/builds/files:
//
//	go run ./pkg/collector/builds/gen.go -version v1.2.3 -commit abc1234
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"log"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/jeubanks/navigator/pkg/collector/builds"
)

// archs are the builds nav carries. Hosts on other CPUs (32-bit ARM, 386,
// riscv64, ppc64le, s390x) are read over plain SSH.
var archs = []string{"amd64", "arm64"}

// maxGzipped is the size budget for one gzipped build.
const maxGzipped = 2_500_000

func main() {
	version := flag.String("version", "dev", "version to stamp")
	commit := flag.String("commit", "none", "commit to stamp")
	out := flag.String("out", "pkg/collector/builds/files", "output directory")
	flag.Parse()

	if err := os.MkdirAll(*out, 0o755); err != nil {
		log.Fatal(err)
	}
	pkg := "github.com/jeubanks/navigator/internal/version"
	ldflags := "-s -w -X " + pkg + ".Version=" + *version + " -X " + pkg + ".Commit=" + *commit
	m := builds.Manifest{Version: *version, Commit: *commit, Files: map[string]builds.File{}}
	tmp, err := os.MkdirTemp("", "nav-collector-build")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	for _, arch := range archs {
		bin := filepath.Join(tmp, "nav-collector-linux-"+arch)
		cmd := exec.Command("go", "build", "-trimpath", "-ldflags", ldflags, "-o", bin, "./cmd/nav-collector")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch, "GOAMD64=v1")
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
		log.Printf("%s: %d bytes, %d gzipped", arch, len(raw), gz.Len())
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(filepath.Join(*out, "manifest.json"), append(b, '\n'), 0o644); err != nil {
		log.Fatal(err)
	}
}

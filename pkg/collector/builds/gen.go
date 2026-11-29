//go:build ignore

// gen builds nav-collector for the embedded platforms, gzips each build
// into files/ and writes files/manifest.json. make collectors runs it:
//
//	go run ./pkg/collector/builds/gen.go -version v1.2.3 -commit abc1234
package main

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"log"
	"os"
	"os/exec"
	"path/filepath"
)

type file struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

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
	m := struct {
		Version string          `json:"version"`
		Commit  string          `json:"commit"`
		Files   map[string]file `json:"files"`
	}{*version, *commit, map[string]file{}}
	tmp, err := os.MkdirTemp("", "nav-collector-build")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	for _, arch := range []string{"amd64", "arm64", "arm"} {
		bin := filepath.Join(tmp, "nav-collector-linux-"+arch)
		cmd := exec.Command("go", "build", "-trimpath", "-ldflags", ldflags, "-o", bin, "./cmd/nav-collector")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch, "GOARM=6", "GOAMD64=v1")
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			log.Fatalf("%s: %v", arch, err)
		}
		raw, err := os.ReadFile(bin)
		if err != nil {
			log.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		name := "nav-collector-linux-" + arch + ".gz"
		f, err := os.Create(filepath.Join(*out, name))
		if err != nil {
			log.Fatal(err)
		}
		zw, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
		if _, err := zw.Write(raw); err != nil {
			log.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			log.Fatal(err)
		}
		if err := f.Close(); err != nil {
			log.Fatal(err)
		}
		m.Files[arch] = file{Name: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(raw))}
		log.Printf("%s: %d bytes, %s", arch, len(raw), name)
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(filepath.Join(*out, "manifest.json"), append(b, '\n'), 0o644); err != nil {
		log.Fatal(err)
	}
}

package collector

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jeubanks/navigator/pkg/collector/protocol"
	"github.com/jeubanks/navigator/pkg/transport"
)

func TestParsePlatform(t *testing.T) {
	for out, want := range map[string]string{
		"Linux\nx86_64\n6.12.0\nhave=gzip\nhave=sha256sum\n": "amd64",
		"Linux\naarch64\n6.1.0-rpi\nhave=gzip\n":             "arm64",
		"Linux\narmv7l\n5.15.0\nhave=gzip\n":                 "arm",
		"Linux\narmv6l\n5.10.0\nhave=gzip\n":                 "arm",
		"Linux\ni686\n4.19.0\nhave=gzip\n":                   "386",
	} {
		p, err := ParsePlatform(out)
		if err != nil || p.GOARCH != want {
			t.Errorf("%q: %q, %v; want %s", out, p.GOARCH, err, want)
		}
	}
	for _, out := range []string{
		"Darwin\narm64\n24.0.0\nhave=gzip\n",
		"Linux\nmips\n5.4.0\nhave=gzip\n",
		"Linux\nx86_64\n2.6.32-754.el6\nhave=gzip\n",
		"Linux\nx86_64\n6.12.0\n",
		"garbage",
	} {
		if _, err := ParsePlatform(out); !errors.Is(err, ErrUnsupported) {
			t.Errorf("%q: err = %v, want ErrUnsupported", out, err)
		}
	}
}

func TestLookupFromDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "nav-collector-linux-arm64"), []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	b, err := Lookup("arm64", dir, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := gunzip(b.Gzipped)
	if err != nil || string(raw) != "binary" || b.Size != 6 || b.SHA256 != sha256hex([]byte("binary")) {
		t.Errorf("build = %+v, %q, %v", b, raw, err)
	}
	if _, err := Lookup("amd64", dir, ""); !errors.Is(err, ErrNoBuild) {
		t.Errorf("missing build: %v", err)
	}
}

// fakeBuild is a shell script standing in for the collector, so the upload
// and run scripts can be exercised on any Unix machine.
func fakeBuild(t *testing.T, body string) *Build {
	t.Helper()
	raw := []byte("#!/bin/sh\n" + body)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	return &Build{GOARCH: "amd64", Gzipped: buf.Bytes(), Size: int64(len(raw)), SHA256: sha256hex(raw), Source: "test"}
}

func needUnix(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the upload scripts are POSIX shell")
	}
	if _, err := exec.LookPath("gzip"); err != nil {
		t.Skip("no gzip")
	}
}

func TestRunUploadsRunsAndCleansUp(t *testing.T) {
	needUnix(t)
	base := t.TempDir()
	// The fake checks it got the request, removes itself as the real one
	// does, and answers.
	b := fakeBuild(t, `[ "$1" = --run ] || exit 64
grep -q '"kind":"netns"' "$2" || exit 65
rm -f "$0" "$2"
printf '{"proto":"nav.collector/v1","collector":{"version":"dev"},"capabilities":["netns"],"euid":0,"results":[{"id":"ns","ok":true,"duration_ms":1,"data":{"0":{}}}]}'
`)
	plat := Platform{OS: "Linux", GOARCH: "amd64", Have: map[string]bool{"gzip": true}}
	res, err := Run(context.Background(), transport.Local{}, Options{Dir: base, platform: &plat, build: b, Timeout: 10 * time.Second},
		[]protocol.Task{{ID: "ns", Kind: protocol.KindNetns}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Response.Results) != 1 || !res.Response.Results[0].OK {
		t.Errorf("response = %+v", res.Response)
	}
	left, _ := filepath.Glob(filepath.Join(base, "nav-collector.*"))
	if len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

func TestRunReportsFailures(t *testing.T) {
	needUnix(t)
	plat := Platform{OS: "Linux", GOARCH: "amd64", Have: map[string]bool{"gzip": true}}
	tasks := []protocol.Task{{ID: "ns", Kind: protocol.KindNetns}}

	_, err := Run(context.Background(), transport.Local{}, Options{Dir: filepath.Join(t.TempDir(), "missing"), platform: &plat, build: fakeBuild(t, "exit 0\n")}, tasks)
	if err == nil || !strings.Contains(err.Error(), "no writable directory") {
		t.Errorf("no dir: %v", err)
	}

	base := t.TempDir()
	bad := fakeBuild(t, "exit 0\n")
	bad.Size++ // what arrives is not what nav meant to send
	_, err = Run(context.Background(), transport.Local{}, Options{Dir: base, platform: &plat, build: bad}, tasks)
	if err == nil || !strings.Contains(err.Error(), "upload check failed") {
		t.Errorf("size mismatch: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(base, "nav-collector.*")); len(left) != 0 {
		t.Errorf("left behind after a failed check: %v", left)
	}

	_, err = Run(context.Background(), transport.Local{}, Options{Dir: base, platform: &plat, build: fakeBuild(t, "echo boom >&2; exit 3\n")}, tasks)
	if err == nil || !strings.Contains(err.Error(), "exit 3: boom") {
		t.Errorf("collector failure: %v", err)
	}
}

func TestScriptsParse(t *testing.T) {
	needUnix(t)
	s := script{build: fakeBuild(t, "exit 0\n"), plat: Platform{Have: map[string]bool{"timeout": true, "ionice": true}},
		request: `{"proto":"nav.collector/v1"}`, timeout: 30 * time.Second, nice: 19}
	for name, sc := range map[string]string{"user run": s.user(true), "user prepare": s.user(false), "root": s.root("/run/user/1000/nav-collector.abc")} {
		cmd := exec.Command("sh", "-n", "-c", sc)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: %v: %s\n%s", name, err, out, sc)
		}
	}
	if !strings.Contains(s.root("/x/nav-collector.abc"), "sha256sum <") || !strings.Contains(s.root("/x"), "chown 0:0") {
		t.Error("root script must copy to a root-owned file and check its hash")
	}
}

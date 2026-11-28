package mikrotik

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
)

// restServer serves a testdata directory the way the RouterOS REST API
// does: every value a string, lists comma-separated, 404 for unknown menus.
func restServer(t *testing.T, dir, user, pass string) *httptest.Server {
	t.Helper()
	data := loadFixture(t, dir)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("%s %s: only GET is allowed", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		if u, p, ok := r.BasicAuth(); !ok || u != user || p != pass {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":401,"message":"Unauthorized"}`))
			return
		}
		path := strings.TrimPrefix(r.URL.Path, "/rest")
		rs, ok := data[path]
		if !ok || path == pIfStats || path == pEthStats {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"detail":"no such command or directory (x)","error":404,"message":"Not Found"}`))
			return
		}
		var body any = rs
		if singletons[path] {
			body = rs[0]
		}
		_ = json.NewEncoder(w).Encode(body)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // expected TLS failures
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func restTarget(t *testing.T, srv *httptest.Server, vars map[string]any) inventory.Target {
	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	p, _ := strconv.Atoi(port)
	return inventory.Target{
		Name: "switch1", Kind: inventory.KindSwitch, Platform: "routeros", Transport: "api",
		Address: host, Port: p, User: "nav", Credentials: "keyring:sw", Vars: vars,
	}
}

func fakeKeyring(t *testing.T, pw string) {
	old := keyringGet
	keyringGet = func(name string) (string, error) {
		if name != "sw" {
			return "", errors.New("no password stored")
		}
		return pw, nil
	}
	t.Cleanup(func() { keyringGet = old })
}

func fingerprint(srv *httptest.Server) string {
	sum := sha256.Sum256(srv.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

func TestCollectOverREST(t *testing.T) {
	fakeKeyring(t, "s3cret")
	srv := restServer(t, crs328, "nav", "s3cret")
	tg := restTarget(t, srv, map[string]any{"tls_fingerprint": fingerprint(srv)})
	f, err := fixedModule().Collect(context.Background(), module.NewEnv(tg, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	d := f.Data
	if d["identity"] != "Switch1" || d["version"] != "7.24.2" || d["via"] != "rest" {
		t.Errorf("facts = %v %v %v", d["identity"], d["version"], d["via"])
	}
	if u, ok := d["unavailable"]; ok {
		t.Errorf("unavailable = %v", u)
	}
	if n := len(d["neighbors"].([]any)); n != 6 {
		t.Errorf("%d neighbors", n)
	}
}

func TestRESTErrors(t *testing.T) {
	srv := restServer(t, crs328, "nav", "s3cret")
	ctx := context.Background()

	fakeKeyring(t, "wrong")
	tg := restTarget(t, srv, map[string]any{"tls_fingerprint": fingerprint(srv)})
	if _, err := New().Collect(ctx, module.NewEnv(tg, nil, nil)); !errors.Is(err, errAuth) {
		t.Errorf("wrong password: %v", err)
	}

	fakeKeyring(t, "s3cret")
	// The test server's certificate is not trusted, and no pin is set.
	tg = restTarget(t, srv, nil)
	if _, err := New().Collect(ctx, module.NewEnv(tg, nil, nil)); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("untrusted certificate: %v", err)
	}
	tg = restTarget(t, srv, map[string]any{"tls_fingerprint": strings.Repeat("ab", 32)})
	if _, err := New().Collect(ctx, module.NewEnv(tg, nil, nil)); err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Errorf("wrong pin: %v", err)
	}

	tg = restTarget(t, srv, nil)
	tg.Credentials = "password"
	if _, err := New().Collect(ctx, module.NewEnv(tg, nil, nil)); err == nil || !strings.Contains(err.Error(), "keyring:<name> or env:<VAR>") {
		t.Errorf("prompt credentials: %v", err)
	}
	tg.Credentials = "env:NAV_TEST_UNSET_VAR"
	if _, err := New().Collect(ctx, module.NewEnv(tg, nil, nil)); err == nil || !strings.Contains(err.Error(), "not set") {
		t.Errorf("unset env: %v", err)
	}
}

// A RouterOS v6 device has no /rest: the error says to use SSH.
func TestRESTOnV6(t *testing.T) {
	fakeKeyring(t, "s3cret")
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	tg := restTarget(t, srv, map[string]any{"tls_insecure": true})
	_, err := New().Collect(context.Background(), module.NewEnv(tg, nil, nil))
	if err == nil || !strings.Contains(err.Error(), "transport: ssh") {
		t.Errorf("err = %v", err)
	}
}

func TestRESTPlainHTTPOptIn(t *testing.T) {
	fakeKeyring(t, "s3cret")
	tg := inventory.Target{Name: "sw", Transport: "api", Address: "192.0.2.1", User: "nav", Credentials: "keyring:sw"}
	s, err := newRESTSource(tg, restTimeout)
	if err != nil {
		t.Fatal(err)
	}
	if s.base != "https://192.0.2.1:443/rest" {
		t.Errorf("default base = %s", s.base)
	}
	tg.Vars = map[string]any{"rest_scheme": "http"}
	if s, _ = newRESTSource(tg, restTimeout); s.base != "http://192.0.2.1:80/rest" {
		t.Errorf("http base = %s", s.base)
	}
	tg.Vars = map[string]any{"rest_scheme": "ftp"}
	if _, err := newRESTSource(tg, restTimeout); err == nil {
		t.Error("ftp scheme accepted")
	}
}

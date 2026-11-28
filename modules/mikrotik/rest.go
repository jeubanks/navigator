package mikrotik

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/transport"
)

// maxBody caps one REST response. A large switch's bridge host table is a
// few MB at most.
const maxBody = 32 << 20

// restSource reads the RouterOS v7 REST API with GET requests only.
type restSource struct {
	base       string // https://host:port/rest
	user, pass string
	client     *http.Client
}

func (*restSource) name() string { return "rest" }

// restOptions are read from target vars.
type restOptions struct {
	scheme      string // https (default) or http
	insecure    bool   // tls_insecure: skip certificate verification
	caFile      string // tls_ca_file: PEM bundle to trust
	fingerprint string // tls_fingerprint: SHA-256 of the leaf certificate
}

func restOptionsFrom(t inventory.Target) (restOptions, error) {
	o := restOptions{scheme: "https"}
	if s := varString(t, "rest_scheme"); s != "" {
		o.scheme = strings.ToLower(s)
	}
	if o.scheme != "https" && o.scheme != "http" {
		return o, fmt.Errorf("vars.rest_scheme %q: want https or http", o.scheme)
	}
	o.insecure = varBool(t, "tls_insecure")
	o.caFile = varString(t, "tls_ca_file")
	o.fingerprint = strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(varString(t, "tls_fingerprint")))
	return o, nil
}

// newRESTSource builds a client for t. Credentials come from the keyring or
// an environment variable, never the inventory.
func newRESTSource(t inventory.Target, timeout time.Duration) (*restSource, error) {
	if t.Address == "" {
		return nil, errors.New("rest: target has no address")
	}
	if t.User == "" {
		return nil, errors.New("rest: target has no user")
	}
	opts, err := restOptionsFrom(t)
	if err != nil {
		return nil, err
	}
	pass, err := apiPassword(t.Credentials)
	if err != nil {
		return nil, err
	}
	port := t.Port
	if port == 0 {
		port = 443
		if opts.scheme == "http" {
			port = 80
		}
	}
	tlsCfg, err := opts.tlsConfig()
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		Proxy:                 nil, // a switch on the LAN is never reached through a proxy
		DialContext:           (&net.Dialer{Timeout: timeout}).DialContext,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: 2 * timeout,
		MaxIdleConnsPerHost:   1,
		ForceAttemptHTTP2:     false,
	}
	return &restSource{
		base:   opts.scheme + "://" + net.JoinHostPort(t.Address, strconv.Itoa(port)) + "/rest",
		user:   t.User,
		pass:   pass,
		client: &http.Client{Transport: tr, CheckRedirect: noRedirects},
	}, nil
}

func noRedirects(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func (o restOptions) tlsConfig() (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	switch {
	case o.fingerprint != "":
		want, err := hex.DecodeString(o.fingerprint)
		if err != nil || len(want) != sha256.Size {
			return nil, errors.New("vars.tls_fingerprint: want the SHA-256 of the certificate in hex")
		}
		// Pin the leaf certificate instead of checking the chain, which
		// suits RouterOS's self-signed certificates.
		cfg.InsecureSkipVerify = true //nolint:gosec // verified by VerifyConnection below
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("tls: no certificate")
			}
			got := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if !strings.EqualFold(hex.EncodeToString(got[:]), o.fingerprint) {
				return fmt.Errorf("tls: certificate fingerprint %x does not match vars.tls_fingerprint", got)
			}
			return nil
		}
	case o.insecure:
		cfg.InsecureSkipVerify = true //nolint:gosec // explicit opt-in per target
	case o.caFile != "":
		b, err := os.ReadFile(expandHome(o.caFile))
		if err != nil {
			return nil, fmt.Errorf("vars.tls_ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("vars.tls_ca_file %s: no PEM certificates", o.caFile)
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

// apiPassword resolves a credentials reference for the REST API.
func apiPassword(ref string) (string, error) {
	scheme, arg, _ := strings.Cut(ref, ":")
	switch {
	case scheme == "keyring" && arg != "":
		return keyringGet(arg)
	case scheme == "env" && arg != "":
		v, ok := os.LookupEnv(arg)
		if !ok || v == "" {
			return "", fmt.Errorf("rest: credentials env:%s: variable is not set", arg)
		}
		return v, nil
	case ref == "":
		return "", errors.New("rest: target has no credentials; use keyring:<name> (nav keyring set <name>) or env:<VAR>")
	default:
		return "", fmt.Errorf("rest: credentials %q: %w (the REST API takes keyring:<name> or env:<VAR>)", ref, transport.ErrUnsupported)
	}
}

// keyringGet is a variable so tests avoid the OS keyring.
var keyringGet = transport.KeyringGet

// get implements source with one GET.
func (s *restSource) get(ctx context.Context, path string) ([]record, error) {
	if path == pIfStats || path == pEthStats {
		return nil, errSkip
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.base+path, nil)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(s.user, s.pass)
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("rest: %w", scrubURL(err))
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("rest: read %s: %w", path, err)
	}
	if len(body) > maxBody {
		return nil, fmt.Errorf("rest: %s: response over %d bytes", path, maxBody)
	}
	switch {
	case resp.StatusCode == http.StatusOK:
		return decodeRecords(body)
	case resp.StatusCode == http.StatusUnauthorized:
		return nil, fmt.Errorf("rest: %w: %s rejected the user or password", errAuth, s.base)
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusBadRequest && strings.Contains(string(body), "no such command"):
		if path == pIdentity {
			return nil, errors.New("rest: /rest not found: the REST API needs RouterOS v7.1 or later; use transport: ssh for v6")
		}
		return nil, errNotFound
	default:
		return nil, fmt.Errorf("rest: GET %s: %s: %s", path, resp.Status, restMessage(body))
	}
}

// restMessage pulls the message out of a RouterOS error body.
func restMessage(b []byte) string {
	var e struct {
		Message string `json:"message"`
		Detail  string `json:"detail"`
	}
	if json.Unmarshal(b, &e) == nil && e.Message != "" {
		if e.Detail != "" {
			return e.Message + ": " + e.Detail
		}
		return e.Message
	}
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// errAuth is wrapped when the device rejects the user or password.
var errAuth = errors.New("authentication failed")

// scrubURL reports a transport error by its cause, without the request URL.
func scrubURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err
	}
	return err
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[1:])
		}
	}
	return p
}

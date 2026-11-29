package container

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ErrNotAllowed is returned for a request outside the read-only allow-list.
var ErrNotAllowed = errors.New("container API: request not allowed")

// allowed are the only API paths the client will request, all with GET.
// Nothing here can start, stop, exec into or change anything.
var allowed = []*regexp.Regexp{
	regexp.MustCompile(`^/_ping$`),
	regexp.MustCompile(`^/version$`),
	regexp.MustCompile(`^/info$`),
	regexp.MustCompile(`^/containers/json$`),
	regexp.MustCompile(`^/containers/[A-Za-z0-9][A-Za-z0-9_.-]*/json$`),
	regexp.MustCompile(`^/networks$`),
	regexp.MustCompile(`^/images/json$`),
}

// Allowed reports whether path (with any query) may be requested.
func Allowed(path string) bool {
	u, err := url.Parse(path)
	if err != nil || u.Scheme != "" || u.Host != "" || u.Fragment != "" || strings.Contains(u.Path, "..") {
		return false
	}
	for _, re := range allowed {
		if re.MatchString(u.Path) {
			return true
		}
	}
	return false
}

// DialFunc opens a connection to the runtime's socket.
type DialFunc func(ctx context.Context) (net.Conn, error)

// Options tune reading.
type Options struct {
	// Redact keeps only environment variable names and hides
	// secret-looking label values (default in nav: true).
	Redact bool
	// Workers bounds concurrent inspect requests or commands (default 4).
	Workers int
	// MaxBody caps one response (default 64 MiB).
	MaxBody int64
}

func (o Options) withDefaults() Options {
	if o.Workers <= 0 {
		o.Workers = 4
	}
	if o.MaxBody <= 0 {
		o.MaxBody = 64 << 20
	}
	return o
}

// Client is a read-only client for the Docker Engine API, which Podman also
// serves. Each request uses its own connection (HTTP/1.1, Connection:
// close), which over SSH is one forwarded channel.
type Client struct {
	hc      *http.Client
	maxBody int64
}

// NewClient returns a client that reaches the API through dial.
func NewClient(dial DialFunc, o Options) *Client {
	o = o.withDefaults()
	tr := &http.Transport{
		DialContext:       func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx) },
		DisableKeepAlives: true,
		// The engine answers locally; this bounds a stuck socket.
		ResponseHeaderTimeout: 30 * time.Second,
	}
	return &Client{hc: &http.Client{Transport: tr}, maxBody: o.MaxBody}
}

// Get requests path and returns the body. Only allow-listed paths are sent.
func (c *Client) Get(ctx context.Context, path string) ([]byte, error) {
	if !Allowed(path) {
		return nil, fmt.Errorf("%w: GET %s", ErrNotAllowed, path)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://engine"+path, nil)
	if err != nil {
		return nil, err
	}
	res, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(bufio.NewReader(res.Body), c.maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", path, err)
	}
	if int64(len(body)) > c.maxBody {
		return nil, fmt.Errorf("GET %s: response over %d bytes", path, c.maxBody)
	}
	if res.StatusCode != http.StatusOK {
		var e struct{ Message string }
		_ = json.Unmarshal(body, &e)
		if e.Message == "" {
			e.Message = strings.TrimSpace(string(body))
		}
		return nil, fmt.Errorf("GET %s: %s: %s", path, res.Status, e.Message)
	}
	return body, nil
}

// ReadAPI reads a runtime through its API. rt carries the ID, name,
// socket and rootless flag; the rest is filled in. A failure to reach the
// engine is an error; a failed images or networks read is in partial.
func ReadAPI(ctx context.Context, c *Client, rt Runtime, o Options) (s *Snapshot, partial map[string]string, err error) {
	o = o.withDefaults()
	version, err := c.Get(ctx, "/version")
	if err != nil {
		return nil, nil, err
	}
	info, err := c.Get(ctx, "/info")
	if err != nil {
		return nil, nil, err
	}
	rt.Via = "socket"
	fillRuntime(&rt, version, info)
	s = &Snapshot{Runtime: rt}

	list, err := c.Get(ctx, "/containers/json?all=1")
	if err != nil {
		return nil, nil, err
	}
	var ids []struct {
		ID string `json:"Id"`
	}
	if err := json.Unmarshal(list, &ids); err != nil {
		return nil, nil, fmt.Errorf("containers: %w", err)
	}
	partial = map[string]string{}
	s.Containers = make([]Container, len(ids))
	got := make([]bool, len(ids))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, o.Workers)
	for i, id := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			b, err := c.Get(ctx, "/containers/"+id.ID+"/json")
			var cs []Container
			if err == nil {
				cs, err = DecodeContainers(b, o.Redact)
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil || len(cs) != 1 {
				// A container removed since the list is not an error.
				if err != nil && !strings.Contains(err.Error(), "404") {
					partial["container "+shortID(id.ID)] = err.Error()
				}
				return
			}
			s.Containers[i], got[i] = cs[0], true
		}()
	}
	wg.Wait()
	kept := s.Containers[:0]
	for i, c := range s.Containers {
		if got[i] {
			kept = append(kept, c)
		}
	}
	s.Containers = kept
	sortContainers(s.Containers)

	if b, err := c.Get(ctx, "/networks"); err != nil {
		partial["networks"] = err.Error()
	} else if s.Networks, err = DecodeNetworks(b); err != nil {
		partial["networks"] = err.Error()
	}
	if b, err := c.Get(ctx, "/images/json"); err != nil {
		partial["images"] = err.Error()
	} else if s.Images, err = DecodeImages(b); err != nil {
		partial["images"] = err.Error()
	}
	countImageUse(s)
	return s, partial, nil
}

package container

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAllowed(t *testing.T) {
	for _, p := range []string{"/_ping", "/version", "/info", "/containers/json?all=1", "/containers/abc123/json", "/networks", "/images/json"} {
		if !Allowed(p) {
			t.Errorf("Allowed(%q) = false", p)
		}
	}
	for _, p := range []string{
		"/containers/abc/exec", "/containers/abc/logs", "/containers/abc/archive?path=/", "/containers/create",
		"/exec/abc/start", "/images/create", "/containers/../json", "/containers/abc/json/../stop",
		"http://evil/version", "/v1.45/containers/abc/kill", "/system/df", "//version",
	} {
		if Allowed(p) {
			t.Errorf("Allowed(%q) = true", p)
		}
	}
}

func TestClientRefusesBeforeSending(t *testing.T) {
	dialled := false
	c := NewClient(func(context.Context) (net.Conn, error) { dialled = true; return nil, errors.New("no") }, Options{})
	_, err := c.Get(context.Background(), "/containers/abc/exec")
	if !errors.Is(err, ErrNotAllowed) || dialled {
		t.Errorf("err = %v, dialled = %v", err, dialled)
	}
}

func TestClientErrorsAndLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method %s", r.Method)
		}
		switch r.URL.Path {
		case "/info":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"message":"boom"}`))
		default:
			_, _ = w.Write([]byte(strings.Repeat("x", 100)))
		}
	}))
	defer srv.Close()
	dial := func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	c := NewClient(dial, Options{MaxBody: 50})
	if _, err := c.Get(context.Background(), "/info"); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("info err = %v", err)
	}
	if _, err := c.Get(context.Background(), "/version"); err == nil || !strings.Contains(err.Error(), "over 50 bytes") {
		t.Errorf("version err = %v", err)
	}
}

const podmanInspect = `[{
  "Id": "08914aa70aac3caf25b240fc074912159d63e6251b0ba2e3e805e67d616bb931",
  "Created": "2026-11-28T18:34:57.951195165-05:00",
  "Name": "web",
  "ImageName": "docker.io/library/nginx:latest",
  "Image": "f603a61590af41c726dca7900c169a4c4768f834e540170da73e295f6726ba9b",
  "Pod": "",
  "RestartCount": 3,
  "State": {"Status": "running", "OOMKilled": true, "ExitCode": 0, "StartedAt": "2026-11-28T18:34:58.468356557-05:00",
    "FinishedAt": "0001-01-01T00:00:00Z", "Health": {"Status": "unhealthy", "FailingStreak": 4}},
  "Config": {"Env": ["DB_PASSWORD=hunter2", "PATH=/usr/bin"], "Labels": {"api_token": "abc", "team": "net"}},
  "HostConfig": {"NetworkMode": "bridge", "Memory": 268435456, "NanoCpus": 1500000000, "PidsLimit": 2048,
    "RestartPolicy": {"Name": "always"}, "CapAdd": ["CAP_NET_ADMIN"],
    "PortBindings": {"80/tcp": [{"HostIp": "", "HostPort": "8081"}]}},
  "NetworkSettings": {"Ports": {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8081"}]},
    "Networks": {"podman": {"IPAddress": "10.88.0.5", "IPPrefixLen": 16, "Gateway": "10.88.0.1"}}},
  "Mounts": [{"Type": "volume", "Name": "data", "Source": "/var/lib/x", "Destination": "/data", "RW": false}]
}]`

func TestDecodePodmanInspect(t *testing.T) {
	cs, err := DecodeContainers([]byte(podmanInspect), true)
	if err != nil || len(cs) != 1 {
		t.Fatal(cs, err)
	}
	c := cs[0]
	if c.ID != "08914aa70aac" || c.Name != "web" || c.Image != "docker.io/library/nginx:latest" || c.ImageID != "f603a61590af" {
		t.Errorf("ids: %+v", c)
	}
	if c.State != "running" || !c.OOMKilled || c.RestartCount != 3 || c.Health != "unhealthy" || c.HealthFailing != 4 || c.RestartPolicy != "always" {
		t.Errorf("state: %+v", c)
	}
	if !c.FinishedAt.IsZero() || c.StartedAt.Location() != time.UTC {
		t.Errorf("times: %v %v", c.StartedAt, c.FinishedAt)
	}
	if c.Limits.MemoryBytes != 256<<20 || c.Limits.CPUs != 1.5 || c.Limits.Pids != 2048 {
		t.Errorf("limits: %+v", c.Limits)
	}
	if len(c.Ports) != 1 || c.Ports[0].HostIP != "127.0.0.1" || c.Ports[0].AllAddresses() {
		t.Errorf("ports (live bindings win): %+v", c.Ports)
	}
	if len(c.Networks) != 1 || c.Networks[0].Address != "10.88.0.5/16" {
		t.Errorf("networks: %+v", c.Networks)
	}
	if c.Mounts[0].Source != "data" || !c.Mounts[0].ReadOnly {
		t.Errorf("mounts: %+v", c.Mounts)
	}
	if strings.Join(c.Env, ",") != "DB_PASSWORD,PATH" || c.Labels["api_token"] != Redacted || c.Labels["team"] != "net" {
		t.Errorf("redaction: %v %v", c.Env, c.Labels)
	}
	raw, _ := DecodeContainers([]byte(podmanInspect), false)
	if raw[0].Env[0] != "DB_PASSWORD=hunter2" || raw[0].Labels["api_token"] != "abc" {
		t.Errorf("unredacted: %v %v", raw[0].Env, raw[0].Labels)
	}
}

func TestDecodeNetworksBothFormats(t *testing.T) {
	docker := `[{"Name":"bridge","Id":"08e0080ac6a1944c","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.17.0.0/16","Gateway":"172.17.0.1"}]},
	  "Options":{"com.docker.network.bridge.name":"docker0","com.docker.network.driver.mtu":"1450"}}]`
	podman := `{"name":"podman","id":"2f259bab93aa","driver":"bridge","network_interface":"podman0",
	  "subnets":[{"subnet":"10.88.0.0/16","gateway":"10.88.0.1"}],"ipv6_enabled":true,"options":{"mtu":"9000"}}`
	d, err := DecodeNetworks([]byte(docker))
	if err != nil || d[0].Bridge != "docker0" || d[0].MTU != 1450 || d[0].Subnets[0] != "172.17.0.0/16" {
		t.Errorf("docker: %+v %v", d, err)
	}
	p, err := DecodeNetworks([]byte(podman))
	if err != nil || p[0].Bridge != "podman0" || p[0].MTU != 9000 || !p[0].IPv6 || p[0].Gateways[0] != "10.88.0.1" {
		t.Errorf("podman: %+v %v", p, err)
	}
}

func TestDecodeImagesTimes(t *testing.T) {
	api := `[{"Id":"sha256:6a3df739b6312289e87d","RepoTags":["nginx:latest","<none>:<none>"],"Created":1795493879,"Size":10,"Containers":1}]`
	cli := `[{"Id":"sha256:6a3df739b6312289e87d","RepoTags":["nginx:latest"],"Created":"2026-11-24T04:17:59Z","Size":10}]`
	a, err := DecodeImages([]byte(api))
	if err != nil {
		t.Fatal(err)
	}
	c, err := DecodeImages([]byte(cli))
	if err != nil {
		t.Fatal(err)
	}
	if !a[0].Created.Equal(c[0].Created) || a[0].ID != "6a3df739b631" || len(a[0].Tags) != 1 || a[0].Containers != 1 || c[0].Containers != -1 {
		t.Errorf("api %+v cli %+v", a[0], c[0])
	}
}

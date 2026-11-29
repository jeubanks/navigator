package container

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestReadCRI(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	v, c, p, i := CRICommands("/run/containerd/containerd.sock")
	out := map[string]string{
		v: "Version:  0.1.0\nRuntimeName:  containerd\nRuntimeVersion:  v1.7.24\nRuntimeApiVersion:  v1\n",
		c: read("crictl-ps.json"), p: read("crictl-pods.json"), i: read("crictl-images.json"),
	}
	run := func(_ context.Context, cmd string) (string, error) { return out[cmd], nil }
	s, err := ReadCRI(context.Background(), run, "/run/containerd/containerd.sock", Runtime{ID: CRI}, Options{Redact: true})
	if err != nil {
		t.Fatal(err)
	}
	if s.Runtime.Name != "containerd" || s.Runtime.Version != "1.7.24" || s.Runtime.Socket == "" {
		t.Errorf("runtime = %+v", s.Runtime)
	}
	if len(s.Containers) != 2 {
		t.Fatalf("containers = %+v (old attempts must collapse)", s.Containers)
	}
	api := s.Containers[0]
	if api.Name != "api" || api.State != "exited" || api.RestartCount != 7 || api.Pod != "shop/api-7f9c" || api.ImageID != "111122223333" || api.Created.IsZero() {
		t.Errorf("api = %+v", api)
	}
	if dns := s.Containers[1]; dns.State != "running" || dns.Pod != "kube-system/coredns-5d78c9869d-x2k4p" {
		t.Errorf("coredns = %+v", dns)
	}
	if len(s.Images) != 3 || s.Images[0].Containers != 1 || s.Images[0].Size != 52428800 {
		t.Errorf("images = %+v", s.Images)
	}
	for _, cmd := range []string{v, c, p, i} {
		if !strings.HasPrefix(cmd, "crictl --runtime-endpoint unix:///run/containerd/containerd.sock ") {
			t.Errorf("command %q", cmd)
		}
	}
}

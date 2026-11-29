package container

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jeubanks/navigator/pkg/container"
	"github.com/jeubanks/navigator/pkg/module"
)

func withNow(t *testing.T, at time.Time) {
	t.Helper()
	old := now
	now = func() time.Time { return at }
	t.Cleanup(func() { now = old })
}

func checksByID(t *testing.T, rs []module.CheckResult) map[string]module.CheckResult {
	t.Helper()
	out := map[string]module.CheckResult{}
	for _, r := range rs {
		out[r.ID] = r
	}
	return out
}

func TestCheckNavdevSockets(t *testing.T) {
	rec := loadRecording(t)
	withNow(t, rec.RecordedAt)
	tr := &replay{rec: rec}
	rs, err := New().Check(context.Background(), newEnv(tr, nil))
	if err != nil {
		t.Fatal(err)
	}
	got := checksByID(t, rs)
	want := map[string]module.Status{
		"container.runtime":      module.StatusPass,
		"container.state":        module.StatusPass,
		"container.restart-loop": module.StatusFail,
		"container.oom":          module.StatusPass,
		"container.health":       module.StatusSkip,
		"container.exposure":     module.StatusWarn,
		"container.privileges":   module.StatusPass,
		"container.image-age":    module.StatusWarn,
		"container.image-cves":   module.StatusSkip,
		"container.limits":       module.StatusPass,
		"container.subnets":      module.StatusPass,
		"container.mtu":          module.StatusPass,
		"container.dns":          module.StatusSkip,
		"container.forwarding":   module.StatusPass,
		"container.disk":         module.StatusPass,
		"container.logs":         module.StatusWarn,
	}
	for id, st := range want {
		if got[id].Status != st {
			t.Errorf("%s = %s (%s), want %s", id, got[id].Status, got[id].Message, st)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %d checks, want %d", len(got), len(want))
	}
	for _, sub := range []string{"docker 29.10.1 (socket, 2 containers)", "podman-rootless 6.1.4 (socket, 1 container)"} {
		if !strings.Contains(got["container.runtime"].Message, sub) {
			t.Errorf("runtime message %q lacks %q", got["container.runtime"].Message, sub)
		}
	}
	// Without sudo, rootful Podman is noted in facts, not warned about.
	if strings.Contains(got["container.runtime"].Message, "podman not read") {
		t.Errorf("runtime warns about rootful podman: %s", got["container.runtime"].Message)
	}
	if m := got["container.restart-loop"].Message; !strings.Contains(m, "docker/flappy is in a restart loop") {
		t.Errorf("restart-loop: %s", m)
	}
	ex := got["container.exposure"].Message
	if !strings.Contains(ex, "docker/web publishes 8080/tcp") || !strings.Contains(ex, "whatever firewalld allows") {
		t.Errorf("exposure: %s", ex)
	}
	if strings.Contains(ex, "podman-rootless/web publishes 8081/tcp on all addresses (container port 80);") {
		t.Errorf("rootless port should not mention the firewall bypass: %s", ex)
	}
	for _, p := range tr.paths {
		if !strings.Contains(p, " GET /") {
			t.Errorf("non-GET request %q", p)
		}
	}
	for _, c := range tr.calls {
		if strings.HasPrefix(c, "sudo") {
			t.Errorf("ran %q without sudo allowed", c)
		}
	}
}

func TestCheckNavdevAllowListsPorts(t *testing.T) {
	rec := loadRecording(t)
	withNow(t, rec.RecordedAt)
	rs, err := New().Check(context.Background(), newEnv(&replay{rec: rec}, map[string]any{
		"container_expose_allow":       []any{"8080/tcp", 8081},
		"container_image_max_age_days": 365,
		"container_restart_warn":       0,
		"container_ignore":             []any{"flap*"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	got := checksByID(t, rs)
	for _, id := range []string{"container.exposure", "container.image-age", "container.restart-loop"} {
		if got[id].Status != module.StatusPass {
			t.Errorf("%s = %s: %s", id, got[id].Status, got[id].Message)
		}
	}
}

func TestCollectNavdevCLIFallback(t *testing.T) {
	rec := loadRecording(t)
	tr := &replay{rec: rec, noSockets: true}
	f, err := New().Collect(context.Background(), newEnv(tr, nil))
	if err != nil {
		t.Fatal(err)
	}
	rts := f.Data["runtimes"].(map[string]any)
	for _, id := range []string{"docker", "podman-rootless"} {
		rt, _ := rts[id].(map[string]any)
		if rt["via"] != "cli" {
			t.Errorf("%s via %v, want cli", id, rt["via"])
		}
	}
	cs := f.Data["containers"].(map[string]any)
	var names []string
	for _, id := range []string{"docker", "podman-rootless"} {
		for _, c := range cs[id].([]any) {
			names = append(names, id+"/"+c.(map[string]any)["name"].(string))
		}
	}
	if got := strings.Join(names, " "); got != "docker/flappy docker/web podman-rootless/web" {
		t.Errorf("containers = %s", got)
	}
	web := cs["podman-rootless"].([]any)[0].(map[string]any)
	if web["image"] != "docker.io/library/nginx:latest" || web["state"] != "running" {
		t.Errorf("podman CLI container = %v", web)
	}
	if env := web["env"].([]any); len(env) == 0 || strings.Contains(env[0].(string), "=") {
		t.Errorf("env not redacted: %v", env)
	}
	nets := f.Data["networks"].(map[string]any)["podman-rootless"].([]any)
	if n := nets[0].(map[string]any); n["name"] != "podman" || n["subnets"].([]any)[0] != "10.88.0.0/16" || n["bridge"] != "podman0" {
		t.Errorf("podman network = %v", n)
	}
}

func TestCollectNavdevSudo(t *testing.T) {
	rec := loadRecording(t)
	f, err := New().Collect(context.Background(), newEnv(&replay{rec: rec}, map[string]any{"sudo": true}))
	if err != nil {
		t.Fatal(err)
	}
	rt, _ := f.Data["runtimes"].(map[string]any)["podman"].(map[string]any)
	if rt["via"] != "cli+sudo" || rt["rootless"] != nil {
		t.Errorf("rootful podman = %v", rt)
	}
	if _, ok := f.Data["unavailable"]; ok {
		t.Errorf("unavailable = %v", f.Data["unavailable"])
	}
}

func TestDockerDaemonDown(t *testing.T) {
	rec := loadRecording(t)
	probe := rec.Commands[CmdProbe]
	probe.Stdout = strings.Replace(probe.Stdout, "Id=docker.service\nLoadState=loaded\nActiveState=active", "Id=docker.service\nLoadState=loaded\nActiveState=failed", 1)
	if probe.Stdout == rec.Commands[CmdProbe].Stdout {
		t.Fatal("probe fixture changed shape")
	}
	rec.Commands[CmdProbe] = probe
	tr := &replay{rec: rec}
	rs, err := New().Check(context.Background(), newEnv(tr, nil))
	if err != nil {
		t.Fatal(err)
	}
	got := checksByID(t, rs)["container.runtime"]
	if got.Status != module.StatusFail || !strings.Contains(got.Message, "docker is installed but not running: docker.service is failed") {
		t.Errorf("runtime = %s: %s", got.Status, got.Message)
	}
	for _, p := range tr.paths {
		if strings.HasPrefix(p, "/run/docker.sock ") {
			t.Errorf("connected to the socket of a stopped docker (it would start it): %s", p)
		}
	}
}

func TestParseProbe(t *testing.T) {
	p := parseProbe("uid=1000\nbin=docker\nsock=/run/docker.sock denied\nsock=/run/user/1000/podman/podman.sock rw\n" +
		"Id=docker.service\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled\n\n" +
		"Id=ufw.service\nLoadState=not-found\nActiveState=inactive\nUnitFileState=\n")
	if p.uid != 1000 || !p.bins["docker"] || p.bins["podman"] {
		t.Errorf("probe = %+v", p)
	}
	if ok, found := p.sockets["/run/docker.sock"]; ok || !found {
		t.Errorf("docker socket = %v %v", ok, found)
	}
	if !p.units["docker.service"].found() || p.units["ufw.service"].found() {
		t.Errorf("units = %+v", p.units)
	}
	cs := p.candidates(nil)
	if len(cs) != 1 || cs[0].rt.ID != "docker" || !cs[0].root || cs[0].sockOK {
		t.Errorf("candidates = %+v", cs)
	}
}

func TestNormRef(t *testing.T) {
	for in, want := range map[string]string{
		"nginx":                          "nginx:latest",
		"docker.io/library/nginx:latest": "nginx:latest",
		"library/nginx:1.27":             "nginx:1.27",
		"registry:5000/app":              "registry:5000/app:latest",
		"ghcr.io/x/y:v1@sha256:abc":      "ghcr.io/x/y:v1",
	} {
		if got := normRef(in); got != want {
			t.Errorf("normRef(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMapNavdev(t *testing.T) {
	rec := loadRecording(t)
	withNow(t, rec.RecordedAt)
	o, err := New().Map(context.Background(), newEnv(&replay{rec: rec}, nil))
	if err != nil {
		t.Fatal(err)
	}
	if o.Device.Name != "navdev" || len(o.Neighbors) != 1 {
		t.Fatalf("observations = %+v", o)
	}
	n := o.Neighbors[0]
	// Without the collector the container sits on its bridge.
	if n.Identity != "navdev/web" || n.LocalInterface != "docker0" || n.Address != "172.17.0.2" || n.Capabilities[0] != "container" {
		t.Errorf("neighbor = %+v", n)
	}
	if len(o.Notes) == 0 {
		t.Error("no note about the veth needing the collector")
	}
}

func TestForwardingRules(t *testing.T) {
	rec := loadRecording(t)
	withNow(t, rec.RecordedAt)
	got := checksByID(t, mustCheck(t, rec, map[string]any{"sudo": true}))
	if r := got["container.forwarding"]; r.Status != module.StatusPass {
		t.Errorf("forwarding with Docker's nftables tables present: %s %s", r.Status, r.Message)
	}
	key := "sudo -n sh -c " + shellQuote(CmdNftTables)
	c, ok := rec.Commands[key]
	if !ok {
		t.Fatalf("no recording of %q", key)
	}
	c.Stdout = "table inet firewalld\n"
	rec.Commands[key] = c
	got = checksByID(t, mustCheck(t, rec, map[string]any{"sudo": true}))
	if r := got["container.forwarding"]; r.Status != module.StatusFail || !strings.Contains(r.Message, "docker-bridges tables are gone") {
		t.Errorf("forwarding without them: %s %s", r.Status, r.Message)
	}
}

func mustCheck(t *testing.T, rec *recording, vars map[string]any) []module.CheckResult {
	t.Helper()
	rs, err := New().Check(context.Background(), newEnv(&replay{rec: rec}, vars))
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func TestCRIThroughCrictl(t *testing.T) {
	rec := loadRecording(t)
	withNow(t, rec.RecordedAt)
	probe := rec.Commands[CmdProbe]
	probe.Stdout = strings.Replace(probe.Stdout, "bin=docker\n", "bin=docker\nbin=crictl\nsock=/run/crio/crio.sock denied\n", 1)
	rec.Commands[CmdProbe] = probe
	read := func(name string) string {
		b, err := os.ReadFile("../../pkg/container/testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	v, c, p, i := container.CRICommands("/run/crio/crio.sock")
	for cmd, out := range map[string]string{
		v: "RuntimeName:  cri-o\nRuntimeVersion:  1.31.1\n", c: read("crictl-ps.json"), p: read("crictl-pods.json"), i: read("crictl-images.json"),
	} {
		rec.Commands["sudo -n sh -c "+shellQuote(cmd)] = recorded{Stdout: out}
	}
	f, err := New().Collect(context.Background(), newEnv(&replay{rec: rec}, map[string]any{"sudo": true}))
	if err != nil {
		t.Fatal(err)
	}
	rt, _ := f.Data["runtimes"].(map[string]any)["cri"].(map[string]any)
	if rt["name"] != "cri-o" || rt["via"] != "crictl+sudo" {
		t.Errorf("cri runtime = %v", rt)
	}
	cs := f.Data["containers"].(map[string]any)["cri"].([]any)
	if len(cs) != 2 || cs[0].(map[string]any)["pod"] != "shop/api-7f9c" {
		t.Errorf("cri containers = %v", cs)
	}
	got := checksByID(t, mustCheck(t, rec, map[string]any{"sudo": true}))
	if m := got["container.restart-loop"].Message; !strings.Contains(m, "cri/api has restarted 7 times") {
		t.Errorf("restart-loop: %s", m)
	}
	// Without sudo CRI is noted as needing root.
	f, _ = New().Collect(context.Background(), newEnv(&replay{rec: rec}, nil))
	if u, _ := f.Data["unavailable"].(map[string]any); u == nil || !strings.Contains(u["cri"].(string), "needs root") {
		t.Errorf("unavailable = %v", f.Data["unavailable"])
	}
}

func TestImageCVEs(t *testing.T) {
	rec := loadRecording(t)
	withNow(t, rec.RecordedAt)
	dir := t.TempDir()
	trivy := `{"ArtifactName": "nginx", "CreatedAt": "2026-11-28T20:00:00Z",
	  "Metadata": {"ImageID": "sha256:c0ffee", "RepoDigests": ["nginx@sha256:6a3df739b6312289e87d70947d900669c1b3087474ece5814b9c01bbf2e6dde3"]},
	  "Results": [{"Vulnerabilities": [
	    {"VulnerabilityID": "CVE-2026-0001", "Severity": "CRITICAL", "FixedVersion": "1.2"},
	    {"VulnerabilityID": "CVE-2026-0002", "Severity": "HIGH"},
	    {"VulnerabilityID": "CVE-2026-0003", "Severity": "LOW"}]}]}`
	grype := `{"matches": [{"vulnerability": {"id": "CVE-2026-0009", "severity": "Medium", "fix": {"state": "fixed"}}}],
	  "source": {"target": {"userInput": "busybox", "imageID": "sha256:feedface", "repoDigests": ["busybox@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4"]}},
	  "descriptor": {"name": "grype", "timestamp": "2026-11-28T20:00:00Z"}}`
	for name, body := range map[string]string{"nginx.json": trivy, "busybox.json": grype, "junk.json": "[]"} {
		if err := os.WriteFile(dir+"/"+name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got := checksByID(t, mustCheck(t, rec, map[string]any{"container_cve_reports": []any{dir + "/*.json"}}))
	r := got["container.image-cves"]
	for _, want := range []string{"nginx (used by docker/web): 1 critical (1 fixable), 1 high (0 fixable) per trivy, e.g. CVE-2026-0001 CVE-2026-0002",
		"report not read",
		// Podman's nginx is the same image by digest.
		"docker.io/library/nginx:latest (used by podman-rootless/web): 1 critical"} {
		if r.Status != module.StatusFail || !strings.Contains(r.Message, want) {
			t.Errorf("image-cves lacks %q: %s %s", want, r.Status, r.Message)
		}
	}
	got = checksByID(t, mustCheck(t, rec, map[string]any{"container_cve_reports": []any{dir + "/nginx.json"}, "container_cve_fail": "none", "container_cve_warn": "critical"}))
	if r := got["container.image-cves"]; r.Status != module.StatusWarn {
		t.Errorf("with fail none: %s %s", r.Status, r.Message)
	}
}

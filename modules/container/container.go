// Package container is Navigator's container module: Docker and Podman
// containers on Linux hosts, read without installing anything.
//
// For each runtime it finds, it reads the engine's API on its unix socket,
// forwarded over the SSH connection nav already has, and falls back to the
// runtime's CLI (through sudo when the socket needs root and sudo is
// allowed). Everything is read-only: the API client sends GET requests to a
// fixed list of paths, and the CLI commands only list and inspect.
package container

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/jeubanks/navigator/pkg/collector/protocol"
	"github.com/jeubanks/navigator/pkg/container"
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/transport"
)

func init() { module.Register(New()) }

// Module implements module.Collector and module.Checker.
type Module struct{}

// New returns the container module.
func New() *Module { return &Module{} }

// Info implements module.Module.
func (*Module) Info() module.Info {
	return module.Info{
		Name:            "container",
		Description:     "Docker and Podman containers, networks and images on Linux hosts, and their checks",
		Kinds:           []inventory.Kind{inventory.KindHost},
		Platforms:       []string{"linux"},
		DefaultPlatform: "linux",
	}
}

// CmdProbe finds runtimes in one round trip: the login user's UID, which
// CLIs exist, which sockets exist and whether this user may use them, and
// the state of the units that matter.
const CmdProbe = `echo "uid=$(id -u)"; echo "host=$(hostname)"; ` +
	`for b in docker podman crictl; do command -v "$b" >/dev/null 2>&1 && echo "bin=$b"; done; ` +
	`for s in /run/docker.sock /var/run/docker.sock /run/podman/podman.sock "/run/user/$(id -u)/podman/podman.sock" /run/containerd/containerd.sock /run/crio/crio.sock; do ` +
	`if [ -S "$s" ]; then if [ -r "$s" ] && [ -w "$s" ]; then echo "sock=$s rw"; else echo "sock=$s denied"; fi; fi; done; ` +
	`systemctl show -p Id -p LoadState -p ActiveState -p UnitFileState docker.service podman.socket firewalld.service ufw.service 2>/dev/null; true`

// probe is CmdProbe's result.
type probe struct {
	uid      int
	hostname string
	bins     map[string]bool
	sockets  map[string]bool // path -> usable by the login user
	units    map[string]unit
}

type unit struct{ load, active, file string }

func (u unit) found() bool { return u.load != "" && u.load != "not-found" }

func parseProbe(s string) probe {
	p := probe{uid: -1, bins: map[string]bool{}, sockets: map[string]bool{}, units: map[string]unit{}}
	var id string
	var u unit
	flush := func() {
		if id != "" {
			p.units[id] = u
		}
		id, u = "", unit{}
	}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			if line == "" {
				flush()
			}
			continue
		}
		switch k {
		case "uid":
			if n, err := strconv.Atoi(v); err == nil {
				p.uid = n
			}
		case "host":
			p.hostname = v
		case "bin":
			p.bins[v] = true
		case "sock":
			sp, mode, _ := strings.Cut(v, " ")
			p.sockets[sp] = mode == "rw"
		case "Id":
			flush()
			id = v
		case "LoadState":
			u.load = v
		case "ActiveState":
			u.active = v
		case "UnitFileState":
			u.file = v
		}
	}
	flush()
	return p
}

// candidate is a runtime that may hold containers.
type candidate struct {
	rt     container.Runtime
	bin    string
	socket string // empty: no socket found
	sockOK bool   // the login user may connect to socket
	root   bool   // the CLI must run as root
}

func (p probe) candidates(want []string) []candidate {
	var out []candidate
	use := func(id string) bool {
		return len(want) == 0 || slices.Contains(want, id) || slices.Contains(want, strings.TrimSuffix(id, "-rootless"))
	}
	sock := func(paths ...string) (string, bool) {
		for _, s := range paths {
			if ok, found := p.sockets[s]; found {
				return s, ok
			}
		}
		return "", false
	}
	if use(container.Docker) && (p.bins["docker"] || p.units["docker.service"].found()) {
		c := candidate{rt: container.Runtime{ID: container.Docker, Name: "docker"}, bin: "docker"}
		c.socket, c.sockOK = sock("/run/docker.sock", "/var/run/docker.sock")
		c.root = !c.sockOK && p.uid != 0
		out = append(out, c)
	}
	if use(container.CRI) && p.bins["crictl"] {
		// containerd or CRI-O, as Kubernetes nodes run them; the socket is
		// root's. Docker's own containerd has no CRI and is skipped.
		for _, s := range []string{"/run/crio/crio.sock", "/run/containerd/containerd.sock"} {
			if _, found := p.sockets[s]; found {
				out = append(out, candidate{rt: container.Runtime{ID: container.CRI, Name: "cri"}, bin: "crictl", socket: s, root: p.uid != 0})
				break
			}
		}
	}
	if p.bins["podman"] {
		if use(container.Podman) {
			c := candidate{rt: container.Runtime{ID: container.Podman, Name: "podman"}, bin: "podman", root: p.uid != 0}
			c.socket, c.sockOK = sock("/run/podman/podman.sock")
			if c.sockOK {
				c.root = false
			}
			out = append(out, c)
		}
		if p.uid > 0 && use(container.PodmanRootless) {
			c := candidate{rt: container.Runtime{ID: container.PodmanRootless, Name: "podman", Rootless: true}, bin: "podman"}
			c.socket, c.sockOK = sock("/run/user/" + strconv.Itoa(p.uid) + "/podman/podman.sock")
			c.rt.Socket = c.socket
			out = append(out, c)
		}
	}
	return out
}

// host is everything read from one target.
type host struct {
	probe probe
	snaps []*container.Snapshot
	// down holds runtimes that are installed but could not be read, with
	// why; unavailable holds data that was left out and why.
	down        map[string]string
	unavailable map[string]string
	ignore      []string
	// collector says whether and how the collector ran; hostNetns is the
	// host's own namespace as it read it.
	collector collectorRun
	hostNetns *protocol.Netns
	// uplink is the host's default-route interface and its MTU, set by
	// container.mtu.
	uplink    string
	uplinkMTU int
}

// exec runs commands, as root through sudo when asked and allowed.
type exec struct {
	tr   transport.Transport
	uid  int
	sudo bool
}

func (e exec) run(ctx context.Context, cmd string, root bool) (string, error) {
	var res transport.Result
	var err error
	if root && e.uid != 0 {
		if !e.sudo {
			return "", errNeedsRoot
		}
		wrapped := "sh -c " + shellQuote(cmd)
		if p, ok := e.tr.(transport.Privileged); ok {
			res, err = p.RunPrivileged(ctx, wrapped)
		} else {
			res, err = e.tr.Run(ctx, "sudo -n "+wrapped)
		}
	} else {
		res, err = e.tr.Run(ctx, cmd)
	}
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		msg := strings.TrimSpace(res.Stderr)
		if msg == "" {
			msg = strings.TrimSpace(res.Stdout)
		}
		if i := strings.IndexByte(msg, '\n'); i > 0 {
			msg = msg[:i]
		}
		return "", fmt.Errorf("exit %d: %s", res.ExitCode, msg)
	}
	return res.Stdout, nil
}

var errNeedsRoot = errors.New("needs root: set become_credentials or vars.sudo")

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// ErrNotLinuxController is returned for a local target on a machine that is
// not Linux.
var ErrNotLinuxController = errors.New("the local transport reads containers only when nav runs on Linux")

func hostTransport(ctx context.Context, env *module.Env) (transport.Transport, error) {
	tr, err := env.Transport(ctx)
	if err != nil {
		return nil, err
	}
	if _, local := tr.(transport.Local); local && runtime.GOOS != "linux" {
		return nil, fmt.Errorf("%w (this machine is %s)", ErrNotLinuxController, runtime.GOOS)
	}
	return tr, nil
}

func gather(ctx context.Context, env *module.Env) (*host, exec, error) {
	tr, err := hostTransport(ctx, env)
	if err != nil {
		return nil, exec{}, err
	}
	vars := env.Target.Vars
	res, err := tr.Run(ctx, CmdProbe)
	if err != nil {
		return nil, exec{}, err
	}
	h := &host{
		probe:       parseProbe(res.Stdout),
		down:        map[string]string{},
		unavailable: map[string]string{},
		ignore:      stringsVar(vars, "container_ignore"),
	}
	x := exec{tr: tr, uid: h.probe.uid, sudo: boolVar(vars, "sudo", false) || env.Target.BecomeCredentials != ""}
	opts := container.Options{Redact: boolVar(vars, "container_redact_env", true), Workers: intVar(vars, "container_workers", 4)}
	ud, canForward := tr.(transport.UnixDialer)
	canForward = canForward && boolVar(vars, "container_socket_forward", true)

	for _, c := range h.probe.candidates(stringsVar(vars, "container_runtimes")) {
		var why []string
		if c.rt.ID == container.CRI {
			h.readCRI(ctx, x, c, opts)
			continue
		}
		if c.rt.ID == container.Docker {
			// Connecting to a socket-activated docker.socket would start
			// the daemon; nav never starts anything.
			if u := h.probe.units["docker.service"]; u.found() && u.active != "active" && u.active != "activating" && u.active != "reloading" {
				h.down[c.rt.ID] = "docker.service is " + u.active + unitEnabled(u)
				continue
			}
		}
		if c.socket != "" && c.sockOK && canForward {
			sock := c.socket
			cl := container.NewClient(func(ctx context.Context) (net.Conn, error) { return ud.DialUnix(ctx, sock) }, opts)
			rt := c.rt
			rt.Socket = sock
			s, partial, err := container.ReadAPI(ctx, cl, rt, opts)
			if err == nil {
				h.add(s, partial)
				continue
			}
			why = append(why, "socket "+sock+": "+err.Error())
			env.Log.Debug("container socket failed, trying the CLI", "runtime", c.rt.ID, "err", err)
		}
		if !h.probe.bins[c.bin] {
			why = append(why, c.bin+" CLI not installed")
			h.down[c.rt.ID] = strings.Join(why, "; ")
			continue
		}
		if c.root && !x.sudo {
			if c.rt.ID == container.Podman && c.socket == "" {
				// Rootful Podman may well be unused; say so only in facts.
				h.unavailable[c.rt.ID] = "rootful containers not read: " + errNeedsRoot.Error()
				continue
			}
			why = append(why, "socket "+c.socket+" needs root or the "+c.bin+" group; "+errNeedsRoot.Error())
			h.unavailable[c.rt.ID] = strings.Join(why, "; ")
			continue
		}
		via := "cli"
		if c.root && x.uid != 0 {
			via = "cli+sudo"
		}
		root := c.root
		run := func(ctx context.Context, cmd string) (string, error) { return x.run(ctx, cmd, root) }
		s, partial, err := container.ReadCLI(ctx, run, c.bin, c.rt, via, opts)
		if err != nil {
			why = append(why, c.bin+" CLI: "+err.Error())
			msg := strings.Join(why, "; ")
			if container.DaemonDown(err.Error()) || c.rt.ID == container.Docker && h.probe.units["docker.service"].active == "failed" {
				h.down[c.rt.ID] = msg
			} else {
				h.unavailable[c.rt.ID] = msg
			}
			continue
		}
		h.add(s, partial)
	}
	if len(h.snaps) > 0 {
		h.runCollector(ctx, env, x)
	}
	return h, x, nil
}

// readCRI reads containerd or CRI-O through crictl, as root.
func (h *host) readCRI(ctx context.Context, x exec, c candidate, opts container.Options) {
	if c.root && !x.sudo {
		h.unavailable[container.CRI] = "crictl needs root: " + errNeedsRoot.Error()
		return
	}
	run := func(ctx context.Context, cmd string) (string, error) { return x.run(ctx, cmd, c.root) }
	s, err := container.ReadCRI(ctx, run, c.socket, c.rt, opts)
	switch {
	case err != nil && strings.Contains(err.Error(), "unknown service runtime.v1"):
		// containerd without its CRI plugin: Docker's.
	case err != nil:
		h.unavailable[container.CRI] = err.Error()
	default:
		s.Runtime.Via = "crictl"
		if c.root && x.uid != 0 {
			s.Runtime.Via = "crictl+sudo"
		}
		h.add(s, nil)
	}
}

func unitEnabled(u unit) string {
	if u.file == "" {
		return ""
	}
	return " (" + u.file + ")"
}

func (h *host) add(s *container.Snapshot, partial map[string]string) {
	if len(h.ignore) > 0 {
		kept := s.Containers[:0]
		for _, c := range s.Containers {
			if !matchAny(h.ignore, c.Name) {
				kept = append(kept, c)
			}
		}
		s.Containers = kept
	}
	h.snaps = append(h.snaps, s)
	for k, v := range partial {
		h.unavailable[s.Runtime.ID+" "+k] = v
	}
}

func matchAny(patterns []string, name string) bool {
	for _, p := range patterns {
		if ok, _ := path.Match(p, name); ok {
			return true
		}
	}
	return false
}

// Collect implements module.Collector.
func (*Module) Collect(ctx context.Context, env *module.Env) (*module.Facts, error) {
	h, _, err := gather(ctx, env)
	if err != nil {
		return nil, err
	}
	return &module.Facts{Data: h.facts()}, nil
}

// facts lays out the data keyed by runtime ID, so diffs read
// container:containers.docker[web].state.
func (h *host) facts() map[string]any {
	runtimes := map[string]any{}
	containers := map[string]any{}
	networks := map[string]any{}
	images := map[string]any{}
	for _, s := range h.snaps {
		id := s.Runtime.ID
		runtimes[id] = toMap(s.Runtime)
		containers[id] = toAny(s.Containers)
		if len(s.Networks) > 0 {
			networks[id] = toAny(s.Networks)
		}
		if len(s.Images) > 0 {
			images[id] = toAny(s.Images)
		}
	}
	for id, why := range h.down {
		runtimes[id] = map[string]any{"id": id, "down": true, "error": why}
	}
	data := map[string]any{"runtimes": runtimes, "containers": containers}
	if len(h.snaps) > 0 {
		data["collector"] = toMap(h.collector)
	}
	if len(networks) > 0 {
		data["networks"] = networks
	}
	if len(images) > 0 {
		data["images"] = images
	}
	if len(h.unavailable) > 0 {
		u := map[string]any{}
		for k, v := range h.unavailable {
			u[k] = v
		}
		data["unavailable"] = u
	}
	return data
}

// toAny turns typed data into the generic form facts use (maps, lists,
// float64), the same as it reads back from a saved run.
func toAny(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var out any
	_ = json.Unmarshal(b, &out)
	if out == nil {
		return []any{}
	}
	return out
}

func toMap(v any) map[string]any {
	m, _ := toAny(v).(map[string]any)
	return m
}

// --- vars ---

func boolVar(vars map[string]any, key string, def bool) bool {
	if v, ok := vars[key].(bool); ok {
		return v
	}
	return def
}

func intVar(vars map[string]any, key string, def int) int {
	switch v := vars[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case uint64:
		return int(v) //nolint:gosec // small config values
	case float64:
		return int(v)
	case string:
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func floatVar(vars map[string]any, key string, def float64) float64 {
	switch v := vars[key].(type) {
	case float64:
		return v
	case int:
		return float64(v)
	case int64:
		return float64(v)
	case uint64:
		return float64(v)
	case string:
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f
		}
	}
	return def
}

func stringsVar(vars map[string]any, key string) []string {
	switch v := vars[key].(type) {
	case []string:
		return v
	case []any:
		var out []string
		for _, x := range v {
			out = append(out, fmt.Sprint(x))
		}
		return out
	case string:
		return strings.Fields(strings.ReplaceAll(v, ",", " "))
	}
	return nil
}

func strVar(vars map[string]any, key, def string) string {
	if v, ok := vars[key]; ok && v != nil {
		return fmt.Sprint(v)
	}
	return def
}

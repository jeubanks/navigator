package container

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The decoders read the Docker Engine API's JSON, which Docker's CLI
// (docker inspect, docker info), Podman's Docker-compatible API and, for
// containers and images, Podman's own CLI share. Field names match without
// regard to case, which covers Podman's lowercase network inspect output.

// shortID trims a "sha256:" prefix and shortens to 12 hex digits.
func shortID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// parseTime reads RFC 3339 times; Go's zero time and empty mean unknown.
func parseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.Year() <= 1 {
		return time.Time{}
	}
	return t.UTC()
}

// flexTime accepts a Unix timestamp or an RFC 3339 string.
type flexTime time.Time

func (f *flexTime) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || string(b) == "null" {
		return nil
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*f = flexTime(parseTime(s))
		return nil
	}
	n, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil {
		return err
	}
	if n > 0 {
		*f = flexTime(time.Unix(n, 0).UTC())
	}
	return nil
}

// decodeList decodes a JSON array, or a single object as a one-item array
// (podman inspect of one ID), into []T.
func decodeList[T any](b []byte) ([]T, error) {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || string(b) == "null" {
		return nil, nil
	}
	if b[0] == '{' {
		var one T
		if err := json.Unmarshal(b, &one); err != nil {
			return nil, err
		}
		return []T{one}, nil
	}
	var out []T
	err := json.Unmarshal(b, &out)
	return out, err
}

type health struct {
	Status        string
	FailingStreak int
}

type binding struct {
	HostIP   string `json:"HostIp"`
	HostPort string
}

type inspect struct {
	ID           string `json:"Id"`
	Name         string
	Created      string
	Image        string
	ImageName    string // Podman
	Pod          string // Podman pod ID
	RestartCount int
	LogPath      string
	State        struct {
		Status      string
		Pid         int
		Restarting  bool
		OOMKilled   bool
		ExitCode    int
		Error       string
		StartedAt   string
		FinishedAt  string
		Health      *health
		Healthcheck *health // Podman before 4
	}
	Config struct {
		Image  string
		User   string
		Env    []string
		Labels map[string]string
	}
	HostConfig struct {
		NetworkMode   string
		Privileged    bool
		CapAdd        []string
		Memory        int64
		MemorySwap    int64
		NanoCpus      int64
		CPUQuota      int64 `json:"CpuQuota"`
		CPUPeriod     int64 `json:"CpuPeriod"`
		PidsLimit     *int64
		RestartPolicy struct{ Name string }
		LogConfig     struct {
			Type   string
			Config map[string]string
		}
		PortBindings map[string][]binding
	}
	NetworkSettings struct {
		Ports    map[string][]binding
		Networks map[string]struct {
			IPAddress   string
			IPPrefixLen int
			Gateway     string
			MacAddress  string
		}
	}
	Mounts []struct {
		Type        string
		Name        string
		Source      string
		Destination string
		RW          bool
	}
}

// DecodeContainers reads container inspect output: an array from the CLI,
// or one object per /containers/{id}/json response.
func DecodeContainers(b []byte, redact bool) ([]Container, error) {
	raw, err := decodeList[inspect](b)
	if err != nil {
		return nil, fmt.Errorf("container inspect: %w", err)
	}
	out := make([]Container, 0, len(raw))
	for i := range raw {
		out = append(out, raw[i].container(redact))
	}
	return out, nil
}

func (r *inspect) container(redact bool) Container {
	c := Container{
		ID:            shortID(r.ID),
		Name:          strings.TrimPrefix(r.Name, "/"),
		Image:         r.Config.Image,
		ImageID:       shortID(r.Image),
		Pod:           r.Pod,
		Created:       parseTime(r.Created),
		State:         r.State.Status,
		ExitCode:      r.State.ExitCode,
		Error:         r.State.Error,
		StartedAt:     parseTime(r.State.StartedAt),
		FinishedAt:    parseTime(r.State.FinishedAt),
		RestartCount:  r.RestartCount,
		RestartPolicy: r.HostConfig.RestartPolicy.Name,
		OOMKilled:     r.State.OOMKilled,
		Privileged:    r.HostConfig.Privileged,
		CapAdd:        r.HostConfig.CapAdd,
		User:          r.Config.User,
		NetworkMode:   r.HostConfig.NetworkMode,
		LogDriver:     r.HostConfig.LogConfig.Type,
		LogPath:       r.LogPath,
		PID:           r.State.Pid,
	}
	if r.ImageName != "" {
		c.Image = r.ImageName
	}
	if c.Pod == "" {
		c.Pod = r.Config.Labels["com.docker.compose.project"]
	}
	if len(c.Pod) == 64 {
		c.Pod = shortID(c.Pod)
	}
	if r.State.Restarting {
		c.State = "restarting"
	}
	if c.RestartPolicy == "no" {
		c.RestartPolicy = ""
	}
	h := r.State.Health
	if h == nil {
		h = r.State.Healthcheck
	}
	if h != nil && h.Status != "" && h.Status != "none" {
		c.Health, c.HealthFailing = h.Status, h.FailingStreak
	}
	if c.LogDriver != "" {
		c.LogMaxSize = r.HostConfig.LogConfig.Config["max-size"]
	}
	c.Limits = Limits{MemoryBytes: r.HostConfig.Memory, MemorySwapBytes: r.HostConfig.MemorySwap}
	switch {
	case r.HostConfig.NanoCpus > 0:
		c.Limits.CPUs = float64(r.HostConfig.NanoCpus) / 1e9
	case r.HostConfig.CPUQuota > 0 && r.HostConfig.CPUPeriod > 0:
		c.Limits.CPUs = float64(r.HostConfig.CPUQuota) / float64(r.HostConfig.CPUPeriod)
	}
	if p := r.HostConfig.PidsLimit; p != nil && *p > 0 {
		c.Limits.Pids = *p
	}
	for name, n := range r.NetworkSettings.Networks {
		a := Attach{Network: name, Gateway: n.Gateway, MAC: n.MacAddress}
		if n.IPAddress != "" {
			a.Address = n.IPAddress + "/" + strconv.Itoa(n.IPPrefixLen)
		}
		c.Networks = append(c.Networks, a)
	}
	sort.Slice(c.Networks, func(i, j int) bool { return c.Networks[i].Network < c.Networks[j].Network })
	ports := r.NetworkSettings.Ports
	if !hasBindings(ports) {
		ports = r.HostConfig.PortBindings
	}
	c.Ports = decodePorts(ports)
	for _, m := range r.Mounts {
		src := m.Source
		if m.Type == "volume" && m.Name != "" {
			src = m.Name
		}
		c.Mounts = append(c.Mounts, Mount{Type: m.Type, Source: src, Destination: m.Destination, ReadOnly: !m.RW})
	}
	c.Env, c.Labels = envAndLabels(r.Config.Env, r.Config.Labels, redact)
	return c
}

func hasBindings(m map[string][]binding) bool {
	for _, b := range m {
		if len(b) > 0 {
			return true
		}
	}
	return false
}

func decodePorts(m map[string][]binding) []Port {
	var out []Port
	for key, bs := range m {
		num, proto, _ := strings.Cut(key, "/")
		cp, _ := strconv.Atoi(num)
		if proto == "" {
			proto = "tcp"
		}
		for _, b := range bs {
			hp, err := strconv.Atoi(b.HostPort)
			if err != nil || hp == 0 {
				continue
			}
			ip := b.HostIP
			if ip == "" {
				ip = "0.0.0.0"
			}
			out = append(out, Port{HostIP: ip, HostPort: hp, ContainerPort: cp, Proto: proto})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].HostPort != out[j].HostPort {
			return out[i].HostPort < out[j].HostPort
		}
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		return out[i].HostIP < out[j].HostIP
	})
	return out
}

// secretKey matches names whose values are likely secrets.
var secretKey = regexp.MustCompile(`(?i)pass|secret|token|key|credential|auth|cert|private`)

// Redacted replaces values nav does not keep.
const Redacted = "<redacted>"

// envAndLabels keeps environment variable names (values only when not
// redacting) and labels, with secret-looking label values redacted.
func envAndLabels(env []string, labels map[string]string, redact bool) ([]string, map[string]string) {
	var keys []string
	for _, e := range env {
		k, v, _ := strings.Cut(e, "=")
		if redact {
			keys = append(keys, k)
		} else {
			keys = append(keys, k+"="+v)
		}
	}
	slices.Sort(keys)
	var out map[string]string
	if len(labels) > 0 {
		out = make(map[string]string, len(labels))
		for k, v := range labels {
			if redact && secretKey.MatchString(k) {
				v = Redacted
			}
			out[k] = v
		}
	}
	return keys, out
}

type rawNetwork struct {
	ID       string `json:"Id"`
	Name     string
	Driver   string
	Internal bool
	// Docker format.
	EnableIPv6 bool
	IPAM       struct {
		Config []struct{ Subnet, Gateway string }
	}
	Options map[string]string
	// Podman's own format (podman network inspect).
	NetworkInterface string `json:"network_interface"`
	IPv6Enabled      bool   `json:"ipv6_enabled"`
	Subnets          []struct{ Subnet, Gateway string }
}

// DecodeNetworks reads /networks or network inspect output.
func DecodeNetworks(b []byte) ([]Network, error) {
	raw, err := decodeList[rawNetwork](b)
	if err != nil {
		return nil, fmt.Errorf("network inspect: %w", err)
	}
	out := make([]Network, 0, len(raw))
	for _, r := range raw {
		n := Network{
			ID: shortID(r.ID), Name: r.Name, Driver: r.Driver, Internal: r.Internal,
			IPv6:   r.EnableIPv6 || r.IPv6Enabled,
			Bridge: r.NetworkInterface,
		}
		cfg := r.IPAM.Config
		if len(cfg) == 0 {
			cfg = r.Subnets
		}
		for _, c := range cfg {
			if c.Subnet != "" {
				n.Subnets = append(n.Subnets, c.Subnet)
			}
			if c.Gateway != "" {
				n.Gateways = append(n.Gateways, c.Gateway)
			}
		}
		if n.Bridge == "" {
			n.Bridge = r.Options["com.docker.network.bridge.name"]
		}
		mtu := r.Options["com.docker.network.driver.mtu"]
		if mtu == "" {
			mtu = r.Options["mtu"]
		}
		n.MTU, _ = strconv.Atoi(mtu)
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

type rawImage struct {
	ID          string `json:"Id"`
	RepoTags    []string
	RepoDigests []string
	Created     flexTime
	Size        int64
	Containers  *int
}

// DecodeImages reads /images/json or image inspect output.
func DecodeImages(b []byte) ([]Image, error) {
	raw, err := decodeList[rawImage](b)
	if err != nil {
		return nil, fmt.Errorf("images: %w", err)
	}
	out := make([]Image, 0, len(raw))
	for _, r := range raw {
		im := Image{ID: shortID(r.ID), Created: time.Time(r.Created), Size: r.Size, Containers: -1, Digests: r.RepoDigests}
		for _, t := range r.RepoTags {
			if t != "<none>:<none>" {
				im.Tags = append(im.Tags, t)
			}
		}
		if r.Containers != nil && *r.Containers >= 0 {
			im.Containers = *r.Containers
		}
		out = append(out, im)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// apiVersion is /version (or the Server part of docker version).
type apiVersion struct {
	Version    string
	APIVersion string `json:"ApiVersion"`
	Components []struct{ Name string }
}

// apiInfo is /info, or docker info --format '{{json .}}'.
type apiInfo struct {
	ServerVersion   string
	DockerRootDir   string
	Driver          string
	LoggingDriver   string
	CgroupDriver    string
	CgroupVersion   string
	IPv4Forwarding  *bool
	FirewallBackend struct{ Driver string }
	NCPU            int
	MemTotal        int64
	SecurityOptions []string
}

// podmanInfo is podman info --format json.
type podmanInfo struct {
	Host struct {
		CgroupManager string
		CgroupVersion string
		CPUs          int `json:"cpus"`
		MemTotal      int64
		Security      struct{ Rootless bool }
	}
	Store struct {
		GraphRoot       string
		GraphDriverName string
	}
	Version struct {
		Version    string
		APIVersion string
	}
}

// fillRuntime sets rt's fields from version and info output, in the
// Docker API format or Podman's own.
func fillRuntime(rt *Runtime, version, info []byte) {
	var v struct {
		apiVersion
		Server *apiVersion
		Client *apiVersion
	}
	if json.Unmarshal(version, &v) == nil {
		av := v.apiVersion
		if v.Server != nil && v.Server.Version != "" {
			av = *v.Server
		} else if av.Version == "" && v.Client != nil {
			av = *v.Client
		}
		rt.Version, rt.APIVersion = av.Version, av.APIVersion
	}
	var pi podmanInfo
	if json.Unmarshal(info, &pi) == nil && pi.Store.GraphRoot != "" {
		rt.DataRoot = pi.Store.GraphRoot
		rt.StorageDriver = pi.Store.GraphDriverName
		rt.CgroupDriver = pi.Host.CgroupManager
		rt.CgroupVersion = strings.TrimPrefix(pi.Host.CgroupVersion, "v")
		rt.CPUs, rt.MemTotal = pi.Host.CPUs, pi.Host.MemTotal
		rt.Rootless = rt.Rootless || pi.Host.Security.Rootless
		if rt.Version == "" {
			rt.Version, rt.APIVersion = pi.Version.Version, pi.Version.APIVersion
		}
		return
	}
	var ai apiInfo
	if json.Unmarshal(info, &ai) != nil {
		return
	}
	rt.DataRoot, rt.StorageDriver, rt.LogDriver = ai.DockerRootDir, ai.Driver, ai.LoggingDriver
	rt.CgroupDriver, rt.CgroupVersion = ai.CgroupDriver, ai.CgroupVersion
	rt.IPv4Forwarding, rt.CPUs, rt.MemTotal = ai.IPv4Forwarding, ai.NCPU, ai.MemTotal
	rt.FirewallBackend = ai.FirewallBackend.Driver
	if rt.Version == "" {
		rt.Version = ai.ServerVersion
	}
	for _, o := range ai.SecurityOptions {
		if strings.Contains(o, "name=rootless") {
			rt.Rootless = true
		}
	}
}

// countImageUse sets each image's container count from the containers.
func countImageUse(s *Snapshot) {
	use := map[string]int{}
	for _, c := range s.Containers {
		use[c.ImageID]++
	}
	for i := range s.Images {
		s.Images[i].Containers = use[s.Images[i].ID]
	}
}

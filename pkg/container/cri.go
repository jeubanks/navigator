package container

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// CRI is the runtime ID for containerd or CRI-O read through crictl.
const CRI = "cri"

// CRICommands returns the read-only crictl commands for a runtime socket.
func CRICommands(sock string) (version, containers, pods, images string) {
	c := "crictl --runtime-endpoint unix://" + sock + " "
	return c + "version", c + "ps -a -o json", c + "pods -o json", c + "images -o json"
}

type criContainer struct {
	ID           string `json:"id"`
	PodSandboxID string `json:"podSandboxId"`
	Metadata     struct {
		Name    string `json:"name"`
		Attempt int    `json:"attempt"`
	} `json:"metadata"`
	Image struct {
		Image string `json:"image"`
	} `json:"image"`
	ImageRef  string            `json:"imageRef"`
	State     string            `json:"state"`
	CreatedAt string            `json:"createdAt"` // nanoseconds since the epoch
	Labels    map[string]string `json:"labels"`
}

type criPod struct {
	ID       string `json:"id"`
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
}

type criImage struct {
	ID          string   `json:"id"`
	RepoTags    []string `json:"repoTags"`
	RepoDigests []string `json:"repoDigests"`
	Size        string   `json:"size"`
}

// criState maps CONTAINER_RUNNING and friends to the model's states.
func criState(s string) string {
	switch s {
	case "CONTAINER_RUNNING":
		return "running"
	case "CONTAINER_EXITED":
		return "exited"
	case "CONTAINER_CREATED":
		return "created"
	}
	return "unknown"
}

// DecodeCRI builds a snapshot from crictl's ps, pods and images output.
// A container's restart count is its CRI attempt number: the kubelet
// creates a new container, one attempt higher, each time it restarts one.
func DecodeCRI(rt Runtime, ps, pods, images []byte, redact bool) (*Snapshot, error) {
	var cs struct {
		Containers []criContainer `json:"containers"`
	}
	if err := json.Unmarshal(ps, &cs); err != nil {
		return nil, fmt.Errorf("crictl ps: %w", err)
	}
	podName := map[string]string{}
	var ps2 struct {
		Items []criPod `json:"items"`
	}
	if json.Unmarshal(pods, &ps2) == nil {
		for _, p := range ps2.Items {
			podName[p.ID] = strings.Trim(p.Metadata.Namespace+"/"+p.Metadata.Name, "/")
		}
	}
	s := &Snapshot{Runtime: rt}
	// crictl ps -a lists every attempt; keep the newest of each name in
	// each pod, as the kubelet does.
	newest := map[string]criContainer{}
	for _, c := range cs.Containers {
		k := c.PodSandboxID + "/" + c.Metadata.Name
		if old, ok := newest[k]; !ok || c.Metadata.Attempt > old.Metadata.Attempt {
			newest[k] = c
		}
	}
	for _, c := range newest {
		ct := Container{
			ID: shortID(c.ID), Name: c.Metadata.Name, Image: c.Image.Image, ImageID: shortID(c.ImageRef),
			Pod: podName[c.PodSandboxID], State: criState(c.State), RestartCount: c.Metadata.Attempt,
		}
		if n, err := strconv.ParseInt(c.CreatedAt, 10, 64); err == nil && n > 0 {
			ct.Created = time.Unix(0, n).UTC()
		}
		_, ct.Labels = envAndLabels(nil, c.Labels, redact)
		s.Containers = append(s.Containers, ct)
	}
	sortContainers(s.Containers)
	var im struct {
		Images []criImage `json:"images"`
	}
	if json.Unmarshal(images, &im) == nil {
		for _, i := range im.Images {
			size, _ := strconv.ParseInt(i.Size, 10, 64)
			s.Images = append(s.Images, Image{ID: shortID(i.ID), Tags: i.RepoTags, Digests: i.RepoDigests, Size: size})
		}
		sort.Slice(s.Images, func(a, b int) bool { return s.Images[a].ID < s.Images[b].ID })
	}
	countImageUse(s)
	return s, nil
}

// ReadCRI reads containerd or CRI-O through crictl, with run choosing
// sudo (the CRI socket is root's).
func ReadCRI(ctx context.Context, run RunFunc, sock string, rt Runtime, o Options) (*Snapshot, error) {
	o = o.withDefaults()
	vCmd, cCmd, pCmd, iCmd := CRICommands(sock)
	version, err := run(ctx, vCmd)
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(version, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "RuntimeName":
			rt.Name = strings.TrimSpace(v)
		case "RuntimeVersion":
			rt.Version = strings.TrimPrefix(strings.TrimSpace(v), "v")
		case "RuntimeApiVersion":
			rt.APIVersion = strings.TrimSpace(v)
		}
	}
	ps, err := run(ctx, cCmd)
	if err != nil {
		return nil, fmt.Errorf("crictl ps: %w", err)
	}
	pods, _ := run(ctx, pCmd)
	images, _ := run(ctx, iCmd)
	rt.Socket = sock
	return DecodeCRI(rt, []byte(ps), []byte(pods), []byte(images), o.Redact)
}

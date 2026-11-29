package container

import (
	"context"
	"net/netip"
	"strings"

	"github.com/jeubanks/navigator/pkg/container"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/topology"
)

// Map implements module.Mapper: every running container on a rootful
// bridge network becomes a device behind its host, on the host's veth
// (when the collector read the namespaces) or its bridge. Rootless and
// host-network containers have no place of their own on the wire.
func (*Module) Map(ctx context.Context, env *module.Env) (*topology.Observations, error) {
	h, _, err := gather(ctx, env)
	if err != nil {
		return nil, err
	}
	name := h.probe.hostname
	if name == "" {
		name = env.Target.Name
	}
	o := &topology.Observations{Source: env.Target.Name, Seen: now().UTC(), Device: topology.DeviceInfo{Name: name, Role: topology.RoleHost, OS: "Linux"}}
	o.Neighbors = h.containerNeighbors(name)
	if !h.collector.Ran && len(o.Neighbors) > 0 {
		o.Notes = append(o.Notes, "containers are placed on their bridge, not their veth: collector_push reads which veth each one uses")
	}
	return o, nil
}

// vethOf finds the host interface a container's interface is paired with:
// its link index names the peer in the host namespace.
func (h *host) vethOf(c *container.Container) string {
	if c.Netns == nil || h.hostNetns == nil {
		return ""
	}
	for _, i := range c.Netns.Interfaces {
		if i.Name == "lo" || i.Link == 0 {
			continue
		}
		for _, hi := range h.hostNetns.Interfaces {
			if hi.Index == i.Link && strings.HasPrefix(hi.Name, "veth") {
				return hi.Name
			}
		}
	}
	return ""
}

func (h *host) containerNeighbors(hostName string) []topology.Neighbor {
	var out []topology.Neighbor
	for _, s := range h.snaps {
		if !rootful(s.Runtime) {
			continue
		}
		bridges := map[string]string{}
		for _, n := range s.Networks {
			bridges[n.Name] = n.Bridge
		}
		for i := range s.Containers {
			c := &s.Containers[i]
			if !c.Running() || userNet(c.NetworkMode) {
				continue
			}
			veth := h.vethOf(c)
			for _, a := range c.Networks {
				local := veth
				if local == "" {
					local = bridges[a.Network]
				}
				if local == "" && a.Network == "bridge" && s.Runtime.Name == "docker" {
					local = "docker0"
				}
				addr := ""
				if p, err := netip.ParsePrefix(a.Address); err == nil {
					addr = p.Addr().String()
				}
				if local == "" || addr == "" && a.MAC == "" {
					continue
				}
				out = append(out, topology.Neighbor{
					LocalInterface: local,
					Identity:       hostName + "/" + c.Name,
					Address:        addr,
					MAC:            a.MAC,
					Platform:       s.Runtime.Name,
					Board:          c.Image,
					SystemDesc:     s.Runtime.ID + " container " + c.ID + " on network " + a.Network,
					Capabilities:   []string{"container"},
					Methods:        []string{"container"},
				})
			}
		}
	}
	return out
}

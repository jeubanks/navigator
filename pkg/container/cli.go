package container

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// RunFunc runs a read-only shell command on the target and returns its
// stdout; a non-zero exit is an error carrying stderr.
type RunFunc func(ctx context.Context, cmd string) (string, error)

// CLICommands returns the commands that read bin (docker or podman).
// Exported so fixtures can be keyed on them. Each prints JSON, or [] when there is nothing to inspect.
func CLICommands(bin string) (version, info, containers, networks, images string) {
	each := func(list, inspect string) string {
		return "ids=$(" + bin + " " + list + ") && if [ -n \"$ids\" ]; then " + bin + " " + inspect + " $ids; else echo '[]'; fi"
	}
	version = bin + " version --format '{{json .}}'"
	info = bin + " info --format '{{json .}}'"
	containers = each("ps -aq --no-trunc", "inspect --type container")
	networks = each("network ls -q --no-trunc", "network inspect")
	images = each("image ls -q --no-trunc", "image inspect")
	return
}

// ReadCLI reads a runtime through its CLI. prefix (such as "sudo -n ") is
// put before bin by the caller's run function, not here; via says how.
func ReadCLI(ctx context.Context, run RunFunc, bin string, rt Runtime, via string, o Options) (s *Snapshot, partial map[string]string, err error) {
	o = o.withDefaults()
	vCmd, iCmd, cCmd, nCmd, imCmd := CLICommands(bin)
	version, err := run(ctx, vCmd)
	if err != nil {
		return nil, nil, err
	}
	info, err := run(ctx, iCmd)
	if err != nil {
		return nil, nil, err
	}
	rt.Via = via
	fillRuntime(&rt, []byte(version), []byte(info))
	s = &Snapshot{Runtime: rt}
	out, err := run(ctx, cCmd)
	if err != nil {
		return nil, nil, fmt.Errorf("containers: %w", err)
	}
	if s.Containers, err = DecodeContainers([]byte(out), o.Redact); err != nil {
		return nil, nil, err
	}
	sortContainers(s.Containers)
	partial = map[string]string{}
	if out, err := run(ctx, nCmd); err != nil {
		partial["networks"] = err.Error()
	} else if s.Networks, err = DecodeNetworks([]byte(out)); err != nil {
		partial["networks"] = err.Error()
	}
	if out, err := run(ctx, imCmd); err != nil {
		partial["images"] = err.Error()
	} else if s.Images, err = DecodeImages([]byte(out)); err != nil {
		partial["images"] = err.Error()
	}
	countImageUse(s)
	return s, partial, nil
}

func sortContainers(cs []Container) {
	sort.Slice(cs, func(i, j int) bool {
		if cs[i].Name != cs[j].Name {
			return cs[i].Name < cs[j].Name
		}
		return cs[i].ID < cs[j].ID
	})
}

// DaemonDown reports whether CLI output says the engine is not running.
func DaemonDown(msg string) bool {
	m := strings.ToLower(msg)
	return strings.Contains(m, "cannot connect to the docker daemon") ||
		strings.Contains(m, "is the docker daemon running") ||
		strings.Contains(m, "unable to connect to podman socket")
}

package container

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// RunFunc runs a read-only shell command on the target and returns its
// stdout; a non-zero exit is an error, an *ExitError when the command ran.
type RunFunc func(ctx context.Context, cmd string) (string, error)

// ExitError is a command that ran but exited non-zero. It keeps what the
// command printed, so a reader can use output that is still good.
type ExitError struct {
	Code           int
	Stdout, Stderr string
}

// Error gives the exit code and the first line of stderr (or of stdout
// when stderr is empty).
func (e *ExitError) Error() string {
	msg := strings.TrimSpace(e.Stderr)
	if msg == "" {
		msg = strings.TrimSpace(e.Stdout)
	}
	if i := strings.IndexByte(msg, '\n'); i > 0 {
		msg = msg[:i]
	}
	return fmt.Sprintf("exit %d: %s", e.Code, msg)
}

// vanished reports whether every line of stderr says an object was gone
// by the time inspect looked for it: a container, network or image
// removed between the list and the inspect.
func vanished(stderr string) bool {
	seen := false
	for _, l := range strings.Split(stderr, "\n") {
		l = strings.ToLower(strings.TrimSpace(l))
		if l == "" {
			continue
		}
		seen = true
		if !strings.Contains(l, "no such ") && !strings.Contains(l, "no container with name or id") &&
			!strings.Contains(l, "image not known") && !strings.Contains(l, "network not found") {
			return false
		}
	}
	return seen
}

// inspected keeps an inspect's output when it failed only because some
// objects vanished mid-read: docker and podman still print the JSON for
// the rest. Any other failure stays an error.
func inspected(out string, err error) (string, error) {
	var ee *ExitError
	if !errors.As(err, &ee) {
		return out, err
	}
	js := bytes.TrimSpace([]byte(ee.Stdout))
	if len(js) == 0 || js[0] != '[' || !json.Valid(js) || !vanished(ee.Stderr) {
		return out, err
	}
	return ee.Stdout, nil
}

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
	out, err := inspected(run(ctx, cCmd))
	if err != nil {
		return nil, nil, fmt.Errorf("containers: %w", err)
	}
	if s.Containers, err = DecodeContainers([]byte(out), o.Redact); err != nil {
		return nil, nil, err
	}
	sortContainers(s.Containers)
	partial = map[string]string{}
	if out, err := inspected(run(ctx, nCmd)); err != nil {
		partial["networks"] = err.Error()
	} else if s.Networks, err = DecodeNetworks([]byte(out)); err != nil {
		partial["networks"] = err.Error()
	}
	if out, err := inspected(run(ctx, imCmd)); err != nil {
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

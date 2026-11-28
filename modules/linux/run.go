package linux

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/jeubanks/navigator/pkg/transport"
)

// prefetchWorkers bounds how many commands run at once. The SSH pool also
// caps sessions per connection (max_sessions, default 8).
const prefetchWorkers = 8

// output is one command's outcome.
type output struct {
	stdout, stderr string
	code           int
	err            error
}

// ok returns the error a section should report when the command failed or
// exited non-zero.
func (o output) failure(cmd string) error {
	if o.err != nil {
		return fmt.Errorf("%s: %w", cmd, o.err)
	}
	if o.code != 0 {
		msg := firstLine(o.stderr)
		if msg == "" {
			msg = firstLine(o.stdout)
		}
		if msg == "" {
			return fmt.Errorf("%s: exit %d", cmd, o.code)
		}
		return fmt.Errorf("%s: exit %d: %s", cmd, o.code, msg)
	}
	return nil
}

// sudoPrefix marks a command to run as root.
const sudoPrefix = "sudo -n "

// runner runs read-only commands once each and remembers the results, so
// sections that share a command do not run it twice.
type runner struct {
	ctx context.Context
	tr  transport.Transport

	mu    sync.Mutex
	cache map[string]*call
}

type call struct {
	once sync.Once
	out  output
}

func newRunner(ctx context.Context, tr transport.Transport) *runner {
	return &runner{ctx: ctx, tr: tr, cache: map[string]*call{}}
}

// get runs cmd, or returns its earlier result.
func (r *runner) get(cmd string) output {
	r.mu.Lock()
	c, ok := r.cache[cmd]
	if !ok {
		c = &call{}
		r.cache[cmd] = c
	}
	r.mu.Unlock()
	c.once.Do(func() {
		var res transport.Result
		var err error
		// "sudo -n <cmd>" goes through the transport's sudo support when it
		// has one, which can supply a sudo password.
		if inner, ok := strings.CutPrefix(cmd, sudoPrefix); ok {
			if p, ok := r.tr.(transport.Privileged); ok {
				res, err = p.RunPrivileged(r.ctx, inner)
			} else {
				res, err = r.tr.Run(r.ctx, cmd)
			}
		} else {
			res, err = r.tr.Run(r.ctx, cmd)
		}
		c.out = output{stdout: res.Stdout, stderr: res.Stderr, code: res.ExitCode, err: err}
	})
	return c.out
}

// ok runs cmd and returns its trimmed stdout, or an error unless it exited 0.
func (r *runner) ok(cmd string) (string, error) {
	o := r.get(cmd)
	if err := o.failure(cmd); err != nil {
		return "", err
	}
	return strings.TrimSpace(o.stdout), nil
}

// prefetch runs cmds concurrently and waits for them.
func (r *runner) prefetch(cmds ...string) {
	sem := make(chan struct{}, prefetchWorkers)
	var wg sync.WaitGroup
	for _, c := range cmds {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			r.get(c)
		}()
	}
	wg.Wait()
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

// lines returns the non-empty lines of s.
func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimRight(l, "\r"); strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

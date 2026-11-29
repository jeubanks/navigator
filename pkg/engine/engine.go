// Package engine fans modules out across targets with bounded concurrency
// and per-target timeouts. Failures are captured per result and never abort
// the run.
package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/topology"
	"github.com/jeubanks/navigator/pkg/transport"
)

// Operation is what the engine asks each module to do.
type Operation string

// Supported operations.
const (
	OpCollect Operation = "collect"
	OpCheck   Operation = "check"
	OpMap     Operation = "map"
)

// Options configure a run.
type Options struct {
	Concurrency int           // max targets in flight; default 8
	Timeout     time.Duration // per target; default 30s
	// ForceTimeout makes Timeout win over a target's own timeout (the
	// --timeout flag).
	ForceTimeout bool
	Modules      []string // restrict to these module names; empty = all
	Dialer       transport.Dialer
	// Secrets resolves credential references for transports other than
	// SSH (SNMP). Nil reads the OS keyring and environment, with no prompt.
	Secrets *transport.Secrets
	Log     *slog.Logger
}

// Result is the outcome of one module on one target.
type Result struct {
	Target string               `json:"target" yaml:"target"`
	Module string               `json:"module" yaml:"module"`
	Facts  *module.Facts        `json:"facts,omitempty" yaml:"facts,omitempty"`
	Checks []module.CheckResult `json:"checks,omitempty" yaml:"checks,omitempty"`
	// Observations are what a Mapper saw (OpMap).
	Observations *topology.Observations `json:"observations,omitempty" yaml:"observations,omitempty"`
	Error        string                 `json:"error,omitempty" yaml:"error,omitempty"`
	Duration     time.Duration          `json:"duration" yaml:"duration"`
}

// Engine runs registered modules against targets.
type Engine struct {
	reg  *module.Registry
	opts Options
}

// New returns an engine over reg.
func New(reg *module.Registry, opts Options) *Engine {
	if opts.Concurrency <= 0 {
		opts.Concurrency = 8
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 30 * time.Second
	}
	if opts.Dialer == nil {
		opts.Dialer = transport.Dial
	}
	if opts.Log == nil {
		opts.Log = slog.New(slog.DiscardHandler)
	}
	return &Engine{reg: reg, opts: opts}
}

// Run executes op on every supported module for every target. Results are
// sorted by target, then module. Targets with no supporting module are
// reported with an error result, so nothing is silently skipped.
func (e *Engine) Run(ctx context.Context, op Operation, targets []inventory.Target) []Result {
	var (
		mu      sync.Mutex
		results []Result
		wg      sync.WaitGroup
		sem     = make(chan struct{}, e.opts.Concurrency)
	)
	for _, t := range targets {
		wg.Add(1)
		go func(t inventory.Target) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				mu.Lock()
				results = append(results, Result{Target: t.Name, Error: ctx.Err().Error()})
				mu.Unlock()
				return
			}
			defer func() { <-sem }()
			rs := e.runTarget(ctx, op, t)
			mu.Lock()
			results = append(results, rs...)
			mu.Unlock()
		}(t)
	}
	wg.Wait()
	sort.Slice(results, func(i, j int) bool {
		if results[i].Target != results[j].Target {
			return results[i].Target < results[j].Target
		}
		return results[i].Module < results[j].Module
	})
	return results
}

func (e *Engine) runTarget(ctx context.Context, op Operation, t inventory.Target) []Result {
	timeout := e.opts.Timeout
	if t.Timeout > 0 && !e.opts.ForceTimeout {
		timeout = t.Timeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	mods := e.modulesFor(t)
	if len(mods) == 0 {
		return []Result{{Target: t.Name, Error: e.noModuleMessage(t)}}
	}

	env := module.NewEnv(t, e.opts.Dialer, e.opts.Log)
	env.Secrets = e.opts.Secrets
	defer func() { _ = env.Close() }()

	var out []Result
	for _, m := range mods {
		start := time.Now()
		r := Result{Target: t.Name, Module: m.Info().Name}
		err := e.runModule(ctx, op, m, env, &r)
		if errors.Is(err, errSkip) {
			continue
		}
		if err != nil {
			r.Error = err.Error()
		}
		r.Duration = time.Since(start).Round(time.Millisecond)
		out = append(out, r)
	}
	return out
}

var errSkip = errors.New("skip")

func (e *Engine) runModule(ctx context.Context, op Operation, m module.Module, env *module.Env, r *Result) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("module panicked: %v", p)
		}
	}()
	switch op {
	case OpCollect:
		c, ok := m.(module.Collector)
		if !ok {
			return errSkip
		}
		f, err := c.Collect(ctx, env)
		if f != nil {
			f.Module, f.Target = r.Module, r.Target
			if f.CollectedAt.IsZero() {
				f.CollectedAt = time.Now().UTC()
			}
		}
		r.Facts = f
		return err
	case OpCheck:
		c, ok := m.(module.Checker)
		if !ok {
			return errSkip
		}
		checks, err := c.Check(ctx, env)
		for i := range checks {
			checks[i].Module, checks[i].Target = r.Module, r.Target
		}
		r.Checks = checks
		return err
	case OpMap:
		mp, ok := m.(module.Mapper)
		if !ok {
			return errSkip
		}
		o, err := mp.Map(ctx, env)
		if o != nil {
			if o.Source == "" {
				o.Source = r.Target
			}
			if o.Seen.IsZero() {
				o.Seen = time.Now().UTC()
			}
		}
		r.Observations = o
		return err
	default:
		return fmt.Errorf("unknown operation %q", op)
	}
}

func (e *Engine) modulesFor(t inventory.Target) []module.Module {
	mods := e.reg.For(t)
	if len(e.opts.Modules) == 0 {
		return mods
	}
	want := map[string]bool{}
	for _, n := range e.opts.Modules {
		want[n] = true
	}
	var out []module.Module
	for _, m := range mods {
		if want[m.Info().Name] {
			out = append(out, m)
		}
	}
	return out
}

// noModuleMessage explains why no module claimed t, naming the platforms
// that modules of t's kind do support so the fix is obvious.
func (e *Engine) noModuleMessage(t inventory.Target) string {
	msg := fmt.Sprintf("no module supports kind %q platform %q", t.Kind, t.Platform)
	var plats []string
	for _, m := range e.reg.All() {
		info := m.Info()
		if !slices.Contains(info.Kinds, t.Kind) {
			continue
		}
		for _, p := range info.Platforms {
			if !slices.Contains(plats, p) {
				plats = append(plats, p)
			}
		}
	}
	if len(plats) > 0 {
		sort.Strings(plats)
		msg += fmt.Sprintf(" (%s modules support: %s)", t.Kind, strings.Join(plats, ", "))
	}
	return msg
}

// Failed reports whether any result errored or has a failing check.
func Failed(results []Result) bool {
	for _, r := range results {
		if r.Error != "" {
			return true
		}
		for _, c := range r.Checks {
			if c.Status.Failed() {
				return true
			}
		}
	}
	return false
}

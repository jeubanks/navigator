// Package module defines the interfaces every Navigator module implements,
// the result types they return, and the registry that holds them.
package module

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/topology"
	"github.com/jeubanks/navigator/pkg/transport"
)

// ErrNotImplemented is returned by stub capabilities.
var ErrNotImplemented = errors.New("not implemented")

// Info describes a module and what it supports.
type Info struct {
	Name        string           `json:"name" yaml:"name"`
	Description string           `json:"description" yaml:"description"`
	Kinds       []inventory.Kind `json:"kinds" yaml:"kinds"`
	// Platforms lists supported platforms. Empty means any platform of a
	// supported kind; a target with no platform matches any module of its
	// kind whose Platforms includes DefaultPlatform.
	Platforms []string `json:"platforms,omitempty" yaml:"platforms,omitempty"`
	// DefaultPlatform is assumed for targets that do not set a platform.
	DefaultPlatform string `json:"default_platform,omitempty" yaml:"default_platform,omitempty"`
	// Transports lists the target transports the module can use. Empty
	// means any. A target on another transport is left to other modules.
	Transports []string `json:"transports,omitempty" yaml:"transports,omitempty"`
	// AnyPlatform makes the module support targets of any platform of its
	// kinds that name one of the transports in Transports. Protocol modules such as SNMP
	// set it, since they read every vendor the same way.
	AnyPlatform bool `json:"any_platform,omitempty" yaml:"any_platform,omitempty"`
}

// Supports reports whether the module can run against t.
func (i Info) Supports(t inventory.Target) bool {
	kindOK := false
	for _, k := range i.Kinds {
		if k == t.Kind {
			kindOK = true
			break
		}
	}
	if !kindOK {
		return false
	}
	onTransport := slices.Contains(i.Transports, t.Transport)
	// A target with no transport is left for the module to reject with a
	// useful message.
	if len(i.Transports) > 0 && !onTransport && t.Transport != "" {
		return false
	}
	if len(i.Platforms) == 0 || (i.AnyPlatform && onTransport) {
		return true
	}
	p := t.Platform
	if p == "" {
		p = i.DefaultPlatform
	}
	for _, x := range i.Platforms {
		if x == p {
			return true
		}
	}
	return false
}

// Module is implemented by every module. Capabilities are the optional
// interfaces below.
type Module interface {
	Info() Info
}

// Discoverer finds new targets reachable from env.Target.
type Discoverer interface {
	Discover(ctx context.Context, env *Env) ([]inventory.Target, error)
}

// Collector gathers read-only facts.
type Collector interface {
	Collect(ctx context.Context, env *Env) (*Facts, error)
}

// Checker evaluates health and compliance checks.
type Checker interface {
	Check(ctx context.Context, env *Env) ([]CheckResult, error)
}

// Mapper reports what a target knows about the network around it: its
// identity, interfaces, and the neighbour, FDB, ARP, VLAN and route tables
// it holds. pkg/topology turns observations from many targets into a map.
type Mapper interface {
	Map(ctx context.Context, env *Env) (*topology.Observations, error)
}

// Applier computes and applies configuration changes.
type Applier interface {
	Plan(ctx context.Context, env *Env, desired map[string]any) (*Plan, error)
	Apply(ctx context.Context, env *Env, plan *Plan) error
}

// Capabilities lists which optional interfaces m implements.
func Capabilities(m Module) []string {
	var caps []string
	if _, ok := m.(Discoverer); ok {
		caps = append(caps, "discover")
	}
	if _, ok := m.(Collector); ok {
		caps = append(caps, "collect")
	}
	if _, ok := m.(Checker); ok {
		caps = append(caps, "check")
	}
	if _, ok := m.(Mapper); ok {
		caps = append(caps, "map")
	}
	if _, ok := m.(Applier); ok {
		caps = append(caps, "apply")
	}
	return caps
}

// Env is what a module receives for one target.
type Env struct {
	Target inventory.Target
	Log    *slog.Logger
	// Secrets resolves credential references for modules that do not use
	// the exec transport (SNMP). Nil reads the OS keyring and environment.
	Secrets *transport.Secrets

	dial transport.Dialer
	once sync.Once
	tr   transport.Transport
	err  error
}

// NewEnv returns an Env whose exec transport is dialled on first use.
func NewEnv(t inventory.Target, dial transport.Dialer, log *slog.Logger) *Env {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Env{Target: t, Log: log.With("target", t.Name), dial: dial}
}

// Transport returns the exec transport, dialling it on first call.
// API-only modules never call it, so they never open a connection.
func (e *Env) Transport(ctx context.Context) (transport.Transport, error) {
	e.once.Do(func() {
		if e.dial == nil {
			e.err = errors.New("no transport dialer configured")
			return
		}
		e.tr, e.err = e.dial(ctx, e.Target)
	})
	return e.tr, e.err
}

// Secret resolves a credential reference (keyring:<name>, env:<VAR> or
// password); label says what it is for, in prompts and errors.
func (e *Env) Secret(ref, label string) (string, error) {
	return e.Secrets.Resolve(ref, label)
}

// Close releases the transport if one was opened.
func (e *Env) Close() error {
	if e.tr != nil {
		return e.tr.Close()
	}
	return nil
}

// Facts are read-only data a module collected from a target.
type Facts struct {
	Module      string         `json:"module" yaml:"module"`
	Target      string         `json:"target" yaml:"target"`
	CollectedAt time.Time      `json:"collected_at" yaml:"collected_at"`
	Data        map[string]any `json:"data" yaml:"data"`
}

// Status is the outcome of a check.
type Status string

// Check statuses, from best to worst.
const (
	StatusPass  Status = "pass"
	StatusSkip  Status = "skip"
	StatusWarn  Status = "warn"
	StatusFail  Status = "fail"
	StatusError Status = "error"
)

// Failed reports whether s should make a run exit non-zero.
func (s Status) Failed() bool { return s == StatusFail || s == StatusError }

// CheckResult is one check against one target.
type CheckResult struct {
	ID      string         `json:"id" yaml:"id"`
	Module  string         `json:"module" yaml:"module"`
	Target  string         `json:"target" yaml:"target"`
	Status  Status         `json:"status" yaml:"status"`
	Message string         `json:"message" yaml:"message"`
	Details map[string]any `json:"details,omitempty" yaml:"details,omitempty"`
}

// Action is the kind of a planned change.
type Action string

// Planned change actions.
const (
	ActionCreate Action = "create"
	ActionUpdate Action = "update"
	ActionDelete Action = "delete"
)

// Change is one resource-level difference between current and desired state.
type Change struct {
	Resource string `json:"resource" yaml:"resource"`
	Action   Action `json:"action" yaml:"action"`
	Before   any    `json:"before,omitempty" yaml:"before,omitempty"`
	After    any    `json:"after,omitempty" yaml:"after,omitempty"`
}

// Plan is the set of changes Apply would make.
type Plan struct {
	Module  string   `json:"module" yaml:"module"`
	Target  string   `json:"target" yaml:"target"`
	Changes []Change `json:"changes" yaml:"changes"`
}

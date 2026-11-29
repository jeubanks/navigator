package module

import (
	"time"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/topology"
)

// Joiner is implemented by modules with checks that need several targets
// at once, such as an NFS client and the server it mounts from. It runs
// after every target's checks in a nav check run, over their results, and
// returns findings whose Target is the target each is about.
type Joiner interface {
	Join(in JoinInput) []CheckResult
}

// JoinInput is a whole run, as a joiner sees it.
type JoinInput struct {
	Targets []TargetChecks
	// Map is the network's latest saved snapshot, nil when there is none.
	Map *topology.Snapshot
	// Previous is the same module's results from the latest saved check
	// run (nav check --save), for trends; empty when there is none.
	Previous   []TargetChecks
	PreviousAt time.Time
}

// TargetChecks is one target's results from one module.
type TargetChecks struct {
	Target inventory.Target
	Module string
	Checks []CheckResult
}

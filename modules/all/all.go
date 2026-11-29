// Package all registers every built-in module. Import it for side effects.
package all

import (
	// Built-in modules register themselves in init.
	_ "github.com/jeubanks/navigator/modules/container"
	_ "github.com/jeubanks/navigator/modules/kubernetes"
	_ "github.com/jeubanks/navigator/modules/linux"
	_ "github.com/jeubanks/navigator/modules/mikrotik"
	_ "github.com/jeubanks/navigator/modules/netfs"
	_ "github.com/jeubanks/navigator/modules/snmp"
)

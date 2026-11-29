//go:build !linux

package agent

import (
	"bufio"
	"os"
	"path/filepath"

	"github.com/jeubanks/navigator/pkg/collector/protocol"
)

// nsHandle needs Linux namespaces.
type nsHandle struct{}

func openNS(FS, int) *nsHandle { return &nsHandle{} }

func (*nsHandle) close() {}

// enterAndRead needs Linux namespaces and netlink.
func enterAndRead(FS, int, *nsHandle) protocol.Netns {
	return protocol.Netns{Error: "network namespaces are read only on Linux"}
}

// readResolv reads rel under root. Only Linux reads container roots, so
// a plain open is enough here.
func readResolv(root, rel string) *protocol.DNS {
	f, err := os.Open(filepath.Join(root, rel))
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	return parseResolv(bufio.NewScanner(f))
}

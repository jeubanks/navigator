//go:build !linux

package agent

import (
	"bufio"
	"os"

	"github.com/jeubanks/navigator/pkg/collector/protocol"
)

// enterAndRead needs Linux namespaces and netlink.
func enterAndRead(FS, int) protocol.Netns {
	return protocol.Netns{Error: "network namespaces are read only on Linux"}
}

func readResolv(path string) *protocol.DNS {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	return parseResolv(bufio.NewScanner(f))
}

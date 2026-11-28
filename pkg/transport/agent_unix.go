//go:build !windows

package transport

import (
	"io"
	"net"
	"os"
)

func defaultAgentSocket() string { return os.Getenv("SSH_AUTH_SOCK") }

func dialAgent(sock string) (io.ReadWriteCloser, error) { return net.Dial("unix", sock) }

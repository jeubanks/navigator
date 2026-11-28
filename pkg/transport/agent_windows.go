//go:build windows

package transport

import (
	"io"
	"net"
	"os"
	"strings"
)

// windowsAgentPipe is the named pipe used by the Windows OpenSSH agent
// service. Pageant 0.75+ can serve the same protocol on a named pipe; point
// SSH_AUTH_SOCK at it to use Pageant instead.
const windowsAgentPipe = `\\.\pipe\openssh-ssh-agent`

func defaultAgentSocket() string {
	if s := os.Getenv("SSH_AUTH_SOCK"); s != "" {
		return s
	}
	return windowsAgentPipe
}

// dialAgent opens a named pipe (\\.\pipe\...) as a file, or a Unix socket
// (supported on Windows 10 1803+, for example from WSL or Git for Windows).
func dialAgent(sock string) (io.ReadWriteCloser, error) {
	if strings.HasPrefix(sock, `\\.\pipe\`) || strings.HasPrefix(sock, `//./pipe/`) {
		return os.OpenFile(sock, os.O_RDWR, 0)
	}
	return net.Dial("unix", sock)
}

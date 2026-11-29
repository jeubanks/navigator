package transport

import (
	"context"
	"fmt"
	"net"
)

// UnixDialer is implemented by transports that can open a stream to a unix
// socket on the target: SSH through OpenSSH's streamlocal forwarding
// (direct-streamlocal@openssh.com), and the local transport directly.
// Container runtimes (Docker, Podman) answer their APIs on such sockets.
//
// The connection is made as the login user, so the socket's permissions
// apply as they would to that user. sshd refuses it when
// AllowStreamLocalForwarding or DisableForwarding forbids forwarding.
type UnixDialer interface {
	DialUnix(ctx context.Context, path string) (net.Conn, error)
}

// DialUnix implements UnixDialer over the pooled SSH connection. It opens a
// channel, not a session, so it does not count against max_sessions.
func (t *sshTransport) DialUnix(ctx context.Context, path string) (net.Conn, error) {
	cl, err := t.conn.client(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", t.name, err)
	}
	c, err := cl.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, fmt.Errorf("%s: ssh: connect to %s: %w", t.name, path, err)
	}
	return c, nil
}

// DialUnix implements UnixDialer on this machine.
func (Local) DialUnix(ctx context.Context, path string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", path)
}

// Inputter is implemented by transports that can feed a command bytes on
// its standard input. The collector upload uses it.
type Inputter interface {
	RunInput(ctx context.Context, cmd string, stdin []byte) (Result, error)
}

// RunInput implements Inputter over SSH.
func (t *sshTransport) RunInput(ctx context.Context, cmd string, stdin []byte) (Result, error) {
	return t.run(ctx, cmd, string(stdin))
}

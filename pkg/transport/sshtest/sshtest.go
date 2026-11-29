// Package sshtest runs an in-process SSH server for tests, so SSH transports
// and modules can be exercised without real hosts. Commands are answered by
// a Handler instead of a shell.
package sshtest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Handler answers one exec request. ctx is cancelled when the client closes
// the session or the connection drops. The return value is the exit status.
type Handler func(ctx context.Context, cmd string, stdout, stderr io.Writer) int

// NoExitStatus is the Handler return value that closes the session
// without an exit status, as sshd does when a session is torn down under it.
const NoExitStatus = -1 << 20

type stdinKey struct{}

// Stdin returns the session's standard input inside a Handler. It reaches
// EOF when the client closes its side; read it only for commands that
// expect input, such as sudo -S.
func Stdin(ctx context.Context) io.Reader {
	if r, ok := ctx.Value(stdinKey{}).(io.Reader); ok {
		return r
	}
	return strings.NewReader("")
}

// Commands returns a Handler that replies with fixed stdout per command and
// exits 127 for anything else, like a shell would.
func Commands(out map[string]string) Handler {
	return func(_ context.Context, cmd string, stdout, stderr io.Writer) int {
		s, ok := out[cmd]
		if !ok {
			_, _ = fmt.Fprintf(stderr, "sh: %s: command not found\n", cmd)
			return 127
		}
		_, _ = io.WriteString(stdout, s)
		return 0
	}
}

// Key is a generated ed25519 key pair.
type Key struct {
	Signer ssh.Signer
	// PEM is the private key in OpenSSH format, unencrypted.
	PEM []byte
}

// NewKey generates a key pair.
func NewKey(t testing.TB) Key {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sg, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return Key{Signer: sg, PEM: pem.EncodeToMemory(blk)}
}

// WriteFile writes the private key to dir/name with 0600 permissions and
// returns its path.
func (k Key) WriteFile(t testing.TB, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, k.PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Server is a running test SSH server listening on 127.0.0.1.
type Server struct {
	Host    string
	Port    int
	HostKey ssh.Signer

	handler     Handler
	streamLocal func(path string) (net.Conn, error)
	authorized  map[string]bool
	ln          net.Listener

	mu      sync.Mutex
	conns   map[net.Conn]bool
	accepts atomic.Int64
	execs   atomic.Int64

	passwordAttempts atomic.Int64
	wg               sync.WaitGroup
}

// Options configure which client credentials a Server accepts.
type Options struct {
	// AuthorizedKeys are accepted for any user.
	AuthorizedKeys []ssh.PublicKey
	// Passwords maps user names to the password the server accepts for
	// them, through the "password" method.
	Passwords map[string]string
	// KeyboardInteractive also accepts Passwords through the
	// keyboard-interactive method, with one echo-off "Password: " question.
	KeyboardInteractive bool
	// NoPasswordMethod disables the "password" method, so only
	// keyboard-interactive (if enabled) can use Passwords.
	NoPasswordMethod bool
	// ServerVersion is the greeting the server sends, for example
	// "SSH-2.0-OpenSSH_9.9". Default: the x/crypto/ssh one.
	ServerVersion string
	// StreamLocal answers direct-streamlocal@openssh.com channels (unix
	// socket forwarding): it returns the connection to splice the channel
	// to, or an error to reject it with. Nil rejects every such channel,
	// as an sshd with AllowStreamLocalForwarding no does.
	StreamLocal func(path string) (net.Conn, error)
}

// NewServer starts a server that accepts the given client public keys and
// answers commands with h. It stops when the test ends.
func NewServer(t testing.TB, h Handler, authorized ...ssh.PublicKey) *Server {
	t.Helper()
	return NewServerWithOptions(t, h, Options{AuthorizedKeys: authorized})
}

// NewServerWithOptions starts a server that accepts the credentials in o and
// answers commands with h. It stops when the test ends.
func NewServerWithOptions(t testing.TB, h Handler, o Options) *Server {
	t.Helper()
	hk := NewKey(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().(*net.TCPAddr)
	s := &Server{
		Host:        "127.0.0.1",
		Port:        addr.Port,
		HostKey:     hk.Signer,
		handler:     h,
		streamLocal: o.StreamLocal,
		authorized:  map[string]bool{},
		ln:          ln,
		conns:       map[net.Conn]bool{},
	}
	for _, k := range o.AuthorizedKeys {
		s.authorized[string(k.Marshal())] = true
	}
	checkPassword := func(user, pw string) bool {
		want, ok := o.Passwords[user]
		return ok && subtle.ConstantTimeCompare([]byte(want), []byte(pw)) == 1
	}
	cfg := &ssh.ServerConfig{
		ServerVersion: o.ServerVersion,
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if s.authorized[string(key.Marshal())] {
				return nil, nil
			}
			return nil, errors.New("unauthorized key")
		},
	}
	if len(o.Passwords) > 0 && !o.NoPasswordMethod {
		cfg.PasswordCallback = func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			s.passwordAttempts.Add(1)
			if checkPassword(c.User(), string(pw)) {
				return nil, nil
			}
			return nil, errors.New("wrong password")
		}
	}
	if len(o.Passwords) > 0 && o.KeyboardInteractive {
		cfg.KeyboardInteractiveCallback = func(c ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			s.passwordAttempts.Add(1)
			ans, err := ask(c.User(), "", []string{"Password: "}, []bool{false})
			if err != nil {
				return nil, err
			}
			if len(ans) == 1 && checkPassword(c.User(), ans[0]) {
				return nil, nil
			}
			return nil, errors.New("wrong password")
		}
	}
	cfg.AddHostKey(hk.Signer)
	s.wg.Add(1)
	go s.serve(cfg)
	t.Cleanup(s.Close)
	return s
}

// PasswordAttempts is the number of password and keyboard-interactive
// attempts made so far.
func (s *Server) PasswordAttempts() int { return int(s.passwordAttempts.Load()) }

// Addr returns host:port.
func (s *Server) Addr() string { return net.JoinHostPort(s.Host, strconv.Itoa(s.Port)) }

// KnownHostsLine returns a known_hosts line for this server's host key.
func (s *Server) KnownHostsLine() string {
	return knownhosts.Line([]string{knownhosts.Normalize(s.Addr())}, s.HostKey.PublicKey())
}

// WriteKnownHosts writes a known_hosts file trusting this server to
// dir/known_hosts and returns its path.
func (s *Server) WriteKnownHosts(t testing.TB, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(p, []byte(s.KnownHostsLine()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Accepts is the number of TCP connections accepted so far.
func (s *Server) Accepts() int { return int(s.accepts.Load()) }

// Execs is the number of exec requests handled so far.
func (s *Server) Execs() int { return int(s.execs.Load()) }

// DropConnections closes every open client connection, as a reboot or a
// network blip would. The server keeps listening.
func (s *Server) DropConnections() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.conns {
		_ = c.Close()
	}
}

// Close stops the server and closes all connections.
func (s *Server) Close() {
	_ = s.ln.Close()
	s.DropConnections()
	s.wg.Wait()
}

func (s *Server) serve(cfg *ssh.ServerConfig) {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.accepts.Add(1)
		s.mu.Lock()
		s.conns[c] = true
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleConn(c, cfg)
			s.mu.Lock()
			delete(s.conns, c)
			s.mu.Unlock()
		}()
	}
}

func (s *Server) handleConn(c net.Conn, cfg *ssh.ServerConfig) {
	defer func() { _ = c.Close() }()
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer func() { _ = sc.Close() }()
	go ssh.DiscardRequests(reqs)
	var wg sync.WaitGroup
	defer wg.Wait()
	for nc := range chans {
		if nc.ChannelType() == "direct-streamlocal@openssh.com" {
			wg.Add(1)
			go func() {
				defer wg.Done()
				s.handleStreamLocal(nc)
			}()
			continue
		}
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "only session channels")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.handleSession(ch, creqs)
		}()
	}
}

func (s *Server) handleSession(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer func() { _ = ch.Close() }()
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), stdinKey{}, io.Reader(ch)))
	defer cancel()
	started := false
	done := make(chan struct{})
	for {
		select {
		case <-done:
			return
		case req, ok := <-reqs:
			if !ok {
				// Client closed the channel: stop the command.
				cancel()
				if started {
					<-done
				}
				return
			}
			switch {
			case req.Type == "exec" && !started:
				var p struct{ Command string }
				if err := ssh.Unmarshal(req.Payload, &p); err != nil {
					_ = req.Reply(false, nil)
					continue
				}
				_ = req.Reply(true, nil)
				started = true
				s.execs.Add(1)
				go func() {
					defer close(done)
					var out, errb bytes.Buffer
					code := s.handler(ctx, p.Command, &out, &errb)
					_, _ = ch.Write(out.Bytes())
					_, _ = ch.Stderr().Write(errb.Bytes())
					if code != NoExitStatus {
						status := make([]byte, 4)
						binary.BigEndian.PutUint32(status, uint32(code)) //nolint:gosec // exit codes are small
						_, _ = ch.SendRequest("exit-status", false, status)
					}
					_ = ch.CloseWrite()
				}()
			case req.Type == "signal":
				cancel()
				_ = req.Reply(true, nil)
			default:
				_ = req.Reply(false, nil)
			}
		}
	}
}

// handleStreamLocal splices a unix socket forwarding channel to the
// connection StreamLocal returns.
func (s *Server) handleStreamLocal(nc ssh.NewChannel) {
	if s.streamLocal == nil {
		_ = nc.Reject(ssh.Prohibited, "administratively prohibited")
		return
	}
	var p struct {
		SocketPath string
		Reserved0  string
		Reserved1  uint32
	}
	if err := ssh.Unmarshal(nc.ExtraData(), &p); err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "bad request")
		return
	}
	conn, err := s.streamLocal(p.SocketPath)
	if err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		_ = conn.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(conn, ch); done <- struct{}{} }()
	go func() { _, _ = io.Copy(ch, conn); _ = ch.CloseWrite(); done <- struct{}{} }()
	<-done
	_ = conn.Close()
	_ = ch.Close()
	<-done
}

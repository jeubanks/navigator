package transport

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/jeubanks/navigator/pkg/transport/sshtest"
)

func TestSSHDialUnix(t *testing.T) {
	var asked []string
	f := newSSHFixtureWith(t, echoHandler, sshtest.Options{
		StreamLocal: func(path string) (net.Conn, error) {
			asked = append(asked, path)
			if path != "/run/test.sock" {
				return nil, errors.New("no such file or directory")
			}
			a, b := net.Pipe()
			go func() {
				defer func() { _ = b.Close() }()
				line, _ := bufio.NewReader(b).ReadString('\n')
				_, _ = b.Write([]byte("echo:" + line))
			}()
			return a, nil
		},
	})
	tr, err := f.pool(t).Dial(context.Background(), f.target)
	if err != nil {
		t.Fatal(err)
	}
	ud, ok := tr.(UnixDialer)
	if !ok {
		t.Fatal("ssh transport does not implement UnixDialer")
	}
	c, err := ud.DialUnix(context.Background(), "/run/test.sock")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	got, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if got != "echo:hello\n" {
		t.Errorf("got %q", got)
	}
	_ = c.Close()

	_, err = ud.DialUnix(context.Background(), "/run/missing.sock")
	var oce *ssh.OpenChannelError
	if !errors.As(err, &oce) || oce.Reason != ssh.ConnectionFailed || !strings.Contains(err.Error(), "/run/missing.sock") {
		t.Errorf("missing socket: err = %v", err)
	}
	if len(asked) != 2 {
		t.Errorf("server saw %v", asked)
	}
}

func TestSSHDialUnixProhibited(t *testing.T) {
	f := newSSHFixture(t, echoHandler)
	tr, err := f.pool(t).Dial(context.Background(), f.target)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tr.(UnixDialer).DialUnix(context.Background(), "/run/test.sock")
	var oce *ssh.OpenChannelError
	if !errors.As(err, &oce) || oce.Reason != ssh.Prohibited {
		t.Errorf("err = %v, want administratively prohibited", err)
	}
}

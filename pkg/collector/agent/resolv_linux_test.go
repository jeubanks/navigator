package agent

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A container's resolv.conf is resolved inside its root: an absolute
// symlink must not reach the host's files, and a FIFO must not hang the
// collector.
func TestResolvStaysInRoot(t *testing.T) {
	host := t.TempDir()
	write(t, host, "/secret", "nameserver 192.0.2.1\n")
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(host, "secret"), filepath.Join(root, "etc/resolv.conf")); err != nil {
		t.Fatal(err)
	}
	if d := readResolv(root, "etc/resolv.conf"); d != nil {
		t.Errorf("followed a symlink out of the root: %+v", d)
	}
	d, err := syscall.Open(root, syscall.O_DIRECTORY|syscall.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if fd, err := openNoSymlinks(d, "etc/resolv.conf"); err == nil {
		_ = syscall.Close(fd)
		t.Error("the fallback followed a symlink")
	}
	_ = syscall.Close(d)

	fifo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(fifo, "etc"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(fifo, "etc/resolv.conf"), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { readResolv(fifo, "etc/resolv.conf"); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("readResolv blocked on a FIFO")
	}
}

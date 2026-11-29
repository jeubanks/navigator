package transport

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// KnownHostsEntries returns the keys the known_hosts files hold for addr
// (host:port), with the file and line of each. Hashed entries match too.
// Files that do not exist are skipped.
func KnownHostsEntries(files []string, addr string) ([]knownhosts.KnownKey, error) {
	var have []string
	for _, f := range files {
		f = expandHome(f)
		if _, err := os.Stat(f); err == nil {
			have = append(have, f)
		}
	}
	if len(have) == 0 {
		return nil, nil
	}
	cb, err := knownhosts.New(have...)
	if err != nil {
		return nil, fmt.Errorf("read known_hosts: %w", err)
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	remote := &net.TCPAddr{IP: net.ParseIP(host)}
	if remote.IP == nil {
		remote.IP = net.IPv4zero
	}
	var ke *knownhosts.KeyError
	if err := cb(addr, remote, probeKey{}); !errors.As(err, &ke) {
		return nil, nil
	}
	return ke.Want, nil
}

// errGotKey stops a handshake once the host key is in hand.
var errGotKey = errors.New("host key received")

// ScanHostKey connects to addr and returns the host key it offers, like
// ssh-keyscan. Nothing is authenticated or run. algorithms, when set, are
// the key types to ask for.
func ScanHostKey(ctx context.Context, addr string, timeout time.Duration, algorithms ...string) (ssh.PublicKey, error) {
	if timeout <= 0 {
		timeout = DefaultSSHConnectTimeout
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	var key ssh.PublicKey
	cfg := &ssh.ClientConfig{
		User:              "navigator",
		HostKeyAlgorithms: algorithms,
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			key = k
			return errGotKey
		},
		Timeout: timeout,
	}
	_, _, _, err = ssh.NewClientConn(conn, addr, cfg)
	if key != nil {
		return key, nil
	}
	if err == nil {
		err = errors.New("no host key offered")
	}
	return nil, fmt.Errorf("ssh %s: %w", addr, err)
}

// AddKnownHost appends a known_hosts line for addr and key to file,
// creating it (0600, and its directory 0700) when needed.
func AddKnownHost(file, addr string, key ssh.PublicKey) error {
	file = expandHome(file)
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(f, knownhosts.Line([]string{knownhosts.Normalize(addr)}, key))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// RemoveKnownHost deletes the lines of file that hold keys for addr and
// returns how many it removed.
func RemoveKnownHost(file, addr string) (int, error) {
	file = expandHome(file)
	entries, err := KnownHostsEntries([]string{file}, addr)
	if err != nil || len(entries) == 0 {
		return 0, err
	}
	drop := map[int]bool{}
	for _, e := range entries {
		drop[e.Line] = true
	}
	lines, err := readLines(file)
	if err != nil {
		return 0, err
	}
	var keep []string
	for i, l := range lines {
		if !drop[i+1] {
			keep = append(keep, l)
		}
	}
	out := strings.Join(keep, "\n")
	if len(keep) > 0 {
		out += "\n"
	}
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, []byte(out), 0o600); err != nil {
		return 0, err
	}
	return len(drop), os.Rename(tmp, file)
}

// KnownHostsLines returns the lines of known_hosts files for entries, so
// they can be copied verbatim (hashed or not) into another file.
func KnownHostsLines(entries []knownhosts.KnownKey) ([]string, error) {
	cache := map[string][]string{}
	var out []string
	for _, e := range entries {
		lines, ok := cache[e.Filename]
		if !ok {
			var err error
			if lines, err = readLines(e.Filename); err != nil {
				return nil, err
			}
			cache[e.Filename] = lines
		}
		if e.Line >= 1 && e.Line <= len(lines) && !slices.Contains(out, lines[e.Line-1]) {
			out = append(out, lines[e.Line-1])
		}
	}
	return out, nil
}

// AppendKnownHostsLines appends raw known_hosts lines to file.
func AppendKnownHostsLines(file string, lines []string) error {
	file = expandHome(file)
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	for _, l := range lines {
		if _, err = fmt.Fprintln(f, l); err != nil {
			break
		}
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// HostPort joins a host and port the way known_hosts and SSH expect.
func HostPort(host string, port int) string {
	if port <= 0 {
		port = DefaultSSHPort
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func readLines(file string) ([]string, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out, sc.Err()
}

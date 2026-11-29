package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jeubanks/navigator/pkg/collector/protocol"
	"github.com/jeubanks/navigator/pkg/transport"
)

// CmdPlatform reports the target's OS, CPU, kernel and the helper tools the
// run script can use.
const CmdPlatform = `uname -s; uname -m; uname -r; for t in gzip sha256sum timeout ionice; do command -v "$t" >/dev/null 2>&1 && echo "have=$t"; done; true`

// Platform is what CmdPlatform found.
type Platform struct {
	OS, Machine, Kernel string
	GOARCH              string // "" when nav has no build for it
	Have                map[string]bool
}

// ErrUnsupported is returned for targets the collector cannot run on.
var ErrUnsupported = errors.New("collector: unsupported platform")

// ParsePlatform reads CmdPlatform's output.
func ParsePlatform(out string) (Platform, error) {
	p := Platform{Have: map[string]bool{}}
	var plain []string
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		l = strings.TrimSpace(l)
		if t, ok := strings.CutPrefix(l, "have="); ok {
			p.Have[t] = true
		} else if l != "" {
			plain = append(plain, l)
		}
	}
	if len(plain) < 3 {
		return p, fmt.Errorf("%w: unexpected uname output %q", ErrUnsupported, out)
	}
	p.OS, p.Machine, p.Kernel = plain[0], plain[1], plain[2]
	if p.OS != "Linux" {
		return p, fmt.Errorf("%w: %s (the collector runs on Linux only)", ErrUnsupported, p.OS)
	}
	switch p.Machine {
	case "x86_64", "amd64":
		p.GOARCH = "amd64"
	case "aarch64", "arm64":
		p.GOARCH = "arm64"
	case "armv8b", "aarch64_be":
		// Big-endian ARM: Go's arm64 build is little-endian only.
		return p, fmt.Errorf("%w: no collector is built for big-endian ARM (%s); the arm64 build is little-endian only", ErrUnsupported, p.Machine)
	case "armv6l", "armv7l", "armv8l", "armhf", "i386", "i486", "i586", "i686", "riscv64", "ppc64le", "s390x":
		// Not built: nav reads these hosts over plain SSH.
		return p, fmt.Errorf("%w: no collector is built for %s (only amd64 and arm64)", ErrUnsupported, p.Machine)
	default:
		return p, fmt.Errorf("%w: %s CPU %q", ErrUnsupported, p.OS, p.Machine)
	}
	// Go needs Linux 3.2 or newer.
	var major, minor int
	if _, err := fmt.Sscanf(p.Kernel, "%d.%d", &major, &minor); err == nil && (major < 3 || major == 3 && minor < 2) {
		return p, fmt.Errorf("%w: kernel %s is older than 3.2", ErrUnsupported, p.Kernel)
	}
	if !p.Have["gzip"] {
		return p, fmt.Errorf("%w: no gzip on the target to unpack the upload", ErrUnsupported)
	}
	return p, nil
}

// Options control one run.
type Options struct {
	// AsRoot runs the collector through sudo (or directly when the login
	// user is root). Most tasks need it.
	AsRoot bool
	// Dir is the one directory to use on the target instead of the search
	// list ($XDG_RUNTIME_DIR, /dev/shm, $TMPDIR or /tmp, /var/tmp, ~/.cache).
	Dir string
	// Timeout bounds the collector on the target (default 60s), and is
	// always shorter than ctx's deadline.
	Timeout time.Duration
	Limits  protocol.Limits
	// LocalDir holds dev builds (NAV_COLLECTOR_DIR); empty uses embedded.
	LocalDir string
	// NavVersion is this nav's version; an embedded build must match it.
	NavVersion string
	// Nice is the scheduling priority (default 19).
	Nice int
	// Sandbox is the policy the collector enforces before it does any
	// work: protocol.SandboxWarn (default), SandboxFiles or SandboxFull.
	Sandbox string

	// Tests replace the platform probe and the build.
	platform *Platform
	build    *Build
}

// Result is a finished run.
type Result struct {
	Response *protocol.Response
	Platform Platform
	Build    *Build
	Duration time.Duration
	// Dir is where it ran on the target (already removed).
	Dir string
}

// Run pushes the collector to the target behind tr, runs tasks and returns
// the response. tr must implement transport.Inputter; AsRoot also uses
// transport.Privileged when available, else "sudo -n".
func Run(ctx context.Context, tr transport.Transport, o Options, tasks []protocol.Task) (*Result, error) {
	start := time.Now()
	in, ok := tr.(transport.Inputter)
	if !ok {
		return nil, fmt.Errorf("collector: transport %T cannot upload files", tr)
	}
	var plat Platform
	if o.platform != nil {
		plat = *o.platform
	} else {
		res, err := tr.Run(ctx, CmdPlatform)
		if err != nil {
			return nil, err
		}
		if plat, err = ParsePlatform(res.Stdout); err != nil {
			return nil, err
		}
	}
	b := o.build
	if b == nil {
		var err error
		if b, err = Lookup(plat.GOARCH, o.LocalDir); err != nil {
			return nil, err
		}
	}
	if b.Source == "embedded" && o.NavVersion != "" && b.Version != o.NavVersion {
		return nil, fmt.Errorf("collector: embedded build is %s but nav is %s", b.Version, o.NavVersion)
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	timeout = min(timeout, protocol.MaxTimeout)
	if dl, ok := ctx.Deadline(); ok {
		// Leave time to upload before and read the answer after.
		if left := time.Until(dl) - 3*time.Second; left < timeout {
			timeout = left
		}
	}
	if timeout < time.Second {
		return nil, errors.New("collector: not enough time left in the target timeout")
	}
	req := protocol.Request{
		Proto: protocol.Version, NavVersion: o.NavVersion, Deadline: time.Now().Add(timeout).UTC(),
		TimeoutMS: timeout.Milliseconds(), Sandbox: o.Sandbox, Limits: o.Limits, Tasks: tasks,
	}
	reqJSON, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	nice := o.Nice
	if nice == 0 {
		nice = 19
	}
	s := script{build: b, plat: plat, dir: o.Dir, request: string(reqJSON), timeout: timeout, nice: nice}

	// The answer is held in memory here: cap it at twice what the
	// collector may print, so a hostile target cannot exhaust this machine.
	maxOut := o.Limits.MaxOutputMB
	if maxOut <= 0 {
		maxOut = 32
	}
	runCtx := transport.WithOutputLimit(ctx, int64(2*maxOut+1)<<20)

	var out transport.Result
	var dir string
	if !o.AsRoot {
		out, err = in.RunInput(runCtx, shWrap(s.user(true)), b.Gzipped)
	} else {
		// Upload as the login user, then let root copy, check and run it.
		prep, perr := in.RunInput(ctx, shWrap(s.user(false)), b.Gzipped)
		if perr != nil {
			return nil, perr
		}
		if prep.ExitCode != 0 {
			return nil, scriptError(prep)
		}
		dir = strings.TrimPrefix(strings.TrimSpace(lastLine(prep.Stdout)), "dir=")
		if !uploadDir(dir) {
			return nil, fmt.Errorf("collector: upload printed %q, not a directory made by mktemp", prep.Stdout)
		}
		cmd := shWrap(s.root(dir))
		// Never twice: a re-run would start a second root collector, or
		// find the upload already removed by the first.
		once := transport.WithoutRetry(runCtx)
		if p, ok := tr.(transport.Privileged); ok {
			out, err = p.RunPrivileged(once, cmd)
		} else {
			out, err = tr.Run(once, "sudo -n "+cmd)
		}
		if err != nil || out.ExitCode != 0 {
			// Root removes the upload on its way out; if sudo never ran,
			// remove it as the user.
			_, _ = tr.Run(context.WithoutCancel(ctx), "rm -rf "+shellQuote(dir))
		}
	}
	if err != nil {
		return nil, err
	}
	if out.ExitCode != protocol.ExitOK && out.ExitCode != protocol.ExitTruncated {
		return nil, scriptError(out)
	}
	var resp protocol.Response
	if err := json.Unmarshal([]byte(out.Stdout), &resp); err != nil {
		return nil, fmt.Errorf("collector: bad response: %w", err)
	}
	if !protocol.Compatible(resp.Proto) {
		return nil, fmt.Errorf("collector: response speaks %q, nav %q", resp.Proto, protocol.Version)
	}
	return &Result{Response: &resp, Platform: plat, Build: b, Duration: time.Since(start), Dir: dir}, nil
}

// uploadDirRE is the shape of the directory the login user's script
// made: an absolute path of plain names whose last is mktemp's
// nav-collector.XXXXXX. Root removes it, so nothing else will do.
var uploadDirRE = regexp.MustCompile(`^(/[A-Za-z0-9._+@:-]+)*/nav-collector\.[A-Za-z0-9]{6}$`)

// uploadDir reports whether dir is a directory root may take the upload
// from and remove.
func uploadDir(dir string) bool {
	if !uploadDirRE.MatchString(dir) || path.Clean(dir) != dir {
		return false
	}
	for _, e := range strings.Split(dir, "/") {
		if e == "." || e == ".." {
			return false
		}
	}
	return true
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return s[i+1:]
	}
	return s
}

// scriptError explains a failed upload or run.
func scriptError(r transport.Result) error {
	msg := strings.TrimSpace(r.Stderr)
	if i := strings.LastIndexByte(msg, '\n'); i >= 0 {
		msg = msg[i+1:]
	}
	switch r.ExitCode {
	case protocol.ExitNoDir:
		return fmt.Errorf("collector: no writable directory on the target allows running programs (noexec mounts or an exec policy such as fapolicyd): %s", msg)
	case protocol.ExitIntegrity:
		return fmt.Errorf("collector: upload check failed: %s", msg)
	case protocol.ExitSandbox:
		return fmt.Errorf("collector: not run, the target cannot sandbox it as collector_sandbox requires: %s", msg)
	case 137:
		return fmt.Errorf("collector: killed on the target (timeout or memory limit): %s", msg)
	}
	return fmt.Errorf("collector: exit %d: %s", r.ExitCode, msg)
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// shWrap runs a script under sh whatever the login shell is.
func shWrap(script string) string { return "sh -c " + shellQuote(script) }

// script builds the shell that uploads and runs the collector.
type script struct {
	build   *Build
	plat    Platform
	dir     string
	request string
	timeout time.Duration
	nice    int
}

// pick finds a private directory where programs may run: it makes one
// under each candidate and runs a two-line script there, which catches
// noexec mounts and exec policies alike. It also removes this user's
// leftovers older than an hour: directories named exactly as mktemp makes
// them, nothing else.
func pickFunc(candidates string) string {
	return `pick() {
  for d in ` + candidates + `; do
    [ -n "$d" ] && [ -d "$d" ] && [ -w "$d" ] || continue
    find "$d" -mindepth 1 -maxdepth 1 -type d -name 'nav-collector.??????' -user "$(id -u)" -mmin +60 -exec rm -rf {} + 2>/dev/null
    w=$(mktemp -d "$d/nav-collector.XXXXXX" 2>/dev/null) || continue
    if printf '#!/bin/sh\nexit 0\n' > "$w/t" && chmod 700 "$w/t" && "$w/t" 2>/dev/null; then rm -f "$w/t"; echo "$w"; return 0; fi
    rm -rf "$w"
  done
  return 1
}
`
}

// runLine is the line that starts the collector in dir $1.
func (s script) runLine(dir string) string {
	pre := ""
	if s.plat.Have["timeout"] {
		pre += "timeout -s KILL " + strconv.Itoa(int(s.timeout.Seconds())+5) + " "
	}
	pre += "nice -n " + strconv.Itoa(s.nice) + " "
	if s.plat.Have["ionice"] {
		pre += "ionice -c3 "
	}
	return pre + `"` + dir + `/c" --run "` + dir + `/req"`
}

// user uploads as the login user. With run it also runs the collector and
// removes everything; without, it leaves only the binary for root and
// prints dir=<path>.
func (s script) user(run bool) string {
	cands := `"${XDG_RUNTIME_DIR:-}" /dev/shm "${TMPDIR:-/tmp}" /var/tmp "$HOME/.cache"`
	if s.dir != "" {
		cands = shellQuote(s.dir)
	}
	var b strings.Builder
	b.WriteString("set -u\numask 077\n")
	b.WriteString(pickFunc(cands))
	b.WriteString("w=$(pick) || { echo 'nav-collector: no writable directory that allows running programs' >&2; exit 97; }\n")
	b.WriteString("trap 'rm -rf \"$w\"' EXIT HUP INT TERM\n")
	b.WriteString("gzip -dc > \"$w/c\" || { echo 'nav-collector: upload failed' >&2; exit 98; }\n")
	if run {
		// Root writes its own copy; it never reads one from here.
		b.WriteString(s.requestFile("$w"))
	}
	fmt.Fprintf(&b, "[ \"$(wc -c < \"$w/c\" | tr -d ' ')\" = %d ] || { echo 'nav-collector: upload truncated' >&2; exit 98; }\n", s.build.Size)
	fmt.Fprintf(&b, "if command -v sha256sum >/dev/null 2>&1; then [ \"$(sha256sum < \"$w/c\" | cut -d' ' -f1)\" = %s ] || { echo 'nav-collector: checksum mismatch' >&2; exit 98; }; fi\n", s.build.SHA256)
	b.WriteString("chmod 700 \"$w/c\"\n")
	if run {
		b.WriteString(s.runLine("$w") + "\nexit $?\n")
	} else {
		b.WriteString("trap - EXIT HUP INT TERM\necho \"dir=$w\"\n")
	}
	return b.String()
}

// requestFile writes the request to dir/req. The JSON is one line, so the
// quoted heredoc passes it through untouched.
func (s script) requestFile(dir string) string {
	return "cat > \"" + dir + "/req\" <<'NAV_COLLECTOR_REQUEST' || exit 98\n" + s.request + "\nNAV_COLLECTOR_REQUEST\n"
}

// mktempName matches the last element of mktemp's nav-collector.XXXXXX.
const mktempName = "nav-collector.[A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9]"

// root takes only the binary from the user's upload in src: it copies it
// into a root-owned directory, checks its size and hash as root, and runs
// it with the request this script carries, never one the login user left.
// It refuses an src not shaped like the user script's mktemp directory
// before it removes anything; both directories go on exit.
func (s script) root(src string) string {
	var b strings.Builder
	b.WriteString("set -u\numask 077\nLC_ALL=C\nexport LC_ALL\nsrc=" + shellQuote(src) + "\n")
	b.WriteString("bad() { echo 'nav-collector: bad upload path' >&2; exit 96; }\n")
	b.WriteString("case \"$src\" in *[!A-Za-z0-9._/+@:-]*|*/./*|*/../*|*//*) bad;; /" + mktempName + "|/*/" + mktempName + ") ;; *) bad;; esac\n")
	b.WriteString("[ -d \"$src\" ] && [ ! -L \"$src\" ] || bad\n")
	b.WriteString(pickFunc(`/run /root /var/tmp /tmp`))
	b.WriteString("w=$(pick) || { rm -rf \"$src\"; echo 'nav-collector: no root directory that allows running programs' >&2; exit 97; }\n")
	b.WriteString("trap 'rm -rf \"$w\" \"$src\"' EXIT HUP INT TERM\n")
	b.WriteString("[ -f \"$src/c\" ] && [ ! -L \"$src/c\" ] || { echo 'nav-collector: upload is not a plain file' >&2; exit 98; }\n")
	b.WriteString("cp \"$src/c\" \"$w/c\" && chown 0:0 \"$w/c\" && chmod 500 \"$w/c\" || exit 98\n")
	b.WriteString(s.requestFile("$w"))
	fmt.Fprintf(&b, "[ \"$(wc -c < \"$w/c\" | tr -d ' ')\" = %d ] || { echo 'nav-collector: upload truncated' >&2; exit 98; }\n", s.build.Size)
	b.WriteString("command -v sha256sum >/dev/null 2>&1 || { echo 'nav-collector: no sha256sum, and root will not run a file it cannot check' >&2; exit 98; }\n")
	fmt.Fprintf(&b, "[ \"$(sha256sum < \"$w/c\" | cut -d' ' -f1)\" = %s ] || { echo 'nav-collector: checksum mismatch' >&2; exit 98; }\n", s.build.SHA256)
	b.WriteString(s.runLine("$w") + "\nexit $?\n")
	return b.String()
}

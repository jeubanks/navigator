package transport

import (
	"context"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestOutputLimitDefault(t *testing.T) {
	if n := OutputLimit(context.Background()); n != DefaultOutputLimit {
		t.Errorf("default = %d", n)
	}
	if n := OutputLimit(WithOutputLimit(context.Background(), 0)); n != DefaultOutputLimit {
		t.Errorf("0 = %d", n)
	}
	if n := OutputLimit(WithOutputLimit(context.Background(), 10)); n != 10 {
		t.Errorf("10 = %d", n)
	}
}

func TestLocalOutputLimit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX shell loop")
	}
	ctx := WithOutputLimit(context.Background(), 1000)
	res, err := Local{}.Run(ctx, "echo short")
	if err != nil || strings.TrimSpace(res.Stdout) != "short" {
		t.Fatalf("under the limit: %+v, %v", res, err)
	}
	// A command that never stops printing is stopped.
	start := time.Now()
	res, err = Local{}.Run(ctx, "while :; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done")
	if !errors.Is(err, ErrOutputLimit) || len(res.Stdout) != 1000 || res.ExitCode != -1 {
		t.Fatalf("over the limit: %d bytes, exit %d, %v", len(res.Stdout), res.ExitCode, err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v to stop", d)
	}
	res, err = Local{}.RunInput(ctx, "cat; cat >&2", []byte(strings.Repeat("y", 1500)))
	if !errors.Is(err, ErrOutputLimit) || len(res.Stdout) != 1000 {
		t.Errorf("RunInput: %d bytes, %v", len(res.Stdout), err)
	}
}

func TestSSHOutputLimit(t *testing.T) {
	h := func(_ context.Context, cmd string, stdout, _ io.Writer) int {
		if cmd == "short" {
			_, _ = io.WriteString(stdout, "ok\n")
			return 0
		}
		// sshtest sends a handler's output when it returns: a few MiB
		// stands in for a target that prints without end.
		_, _ = io.WriteString(stdout, strings.Repeat("x", 4<<20))
		return 0
	}
	f := newSSHFixture(t, h)
	tr, err := f.pool(t).Dial(context.Background(), f.target)
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithOutputLimit(context.Background(), 4096)
	if res, err := tr.Run(ctx, "short"); err != nil || res.Stdout != "ok\n" {
		t.Fatalf("under the limit: %+v, %v", res, err)
	}
	start := time.Now()
	res, err := tr.Run(ctx, "flood")
	if !errors.Is(err, ErrOutputLimit) || len(res.Stdout) != 4096 || !strings.Contains(err.Error(), "web-1") {
		t.Fatalf("over the limit: %d bytes, %v", len(res.Stdout), err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v to stop", d)
	}
	// The connection is still good for the next command.
	if res, err := tr.Run(context.Background(), "short"); err != nil || res.Stdout != "ok\n" {
		t.Errorf("after the limit: %+v, %v", res, err)
	}
}

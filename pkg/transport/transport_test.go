package transport

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/pkg/inventory"
)

func TestLocalRun(t *testing.T) {
	cmd := "echo hello; echo oops >&2; exit 3"
	if runtime.GOOS == "windows" {
		cmd = "echo hello& echo oops 1>&2& exit /b 3"
	}
	res, err := Local{}.Run(context.Background(), cmd)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(res.Stdout) != "hello" || strings.TrimSpace(res.Stderr) != "oops" || res.ExitCode != 3 {
		t.Errorf("unexpected result %+v", res)
	}
}

func TestDial(t *testing.T) {
	ctx := context.Background()
	if _, err := Dial(ctx, inventory.Target{Name: "l", Transport: "local"}); err != nil {
		t.Errorf("local: %v", err)
	}
	if _, err := Dial(ctx, inventory.Target{Name: "s", Transport: "ssh"}); err == nil || !strings.Contains(err.Error(), "no address") {
		t.Errorf("ssh without address: got %v", err)
	}
	if _, err := Dial(ctx, inventory.Target{Name: "x", Transport: "telnet"}); !errors.Is(err, ErrUnsupported) {
		t.Errorf("telnet: want ErrUnsupported, got %v", err)
	}
	if _, err := Dial(ctx, inventory.Target{Name: "r", Address: "10.0.0.1"}); err == nil {
		t.Error("remote address without transport should fail")
	}
}
